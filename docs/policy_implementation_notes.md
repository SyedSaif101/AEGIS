# Policy implementation notes (implementation phase of the frozen design: revision 4.8 active, revisions 4.7, 4.6 and 4.5 preserved)

The specification is frozen (`docs/experiment_design_qwen_roles.md`, revision 4.8, owner-approved and frozen 2026-12-22:
manifest `evaluation/freeze/freeze_manifest_rev4_8.json`, sha256 `89ede05c…`, record `freeze_record_rev4_8.json`, sha256
`a2b71c74…`). Revision 4.8 (finding FD-T1, §12) changed only the Triage cell of row 8c (`high` -> `medium`), the Expected cell of
matrix rows (TI-U3, D4) and (TI-U3, T:8c), an explanatory note after the §5.10 table, §10.1 and the draft-version references
(drafts v7 -> v8: draft D4's gold triage `high` -> `medium`), the header and §13.8; §5.9 (TRIAGE-2.4) and every other policy section
are byte-identical to revision 4.7. Revision 4.7 (manifest `freeze_manifest_rev4_7.json`, sha256 `bdb1e8de…`, record
`freeze_record_rev4_7.json`, sha256 `cb359780…`) is preserved byte-identical, its design document archived as
`docs/archive/experiment_design_qwen_roles_rev4_7.md` (sha256 `5817dfb7…`), drafts v7 and builder v7 kept unchanged, and is
independently verifiable with `verify_frozen_spec.py --revision 4.7` (§1). Revision 4.7 changed only §5.8 (COMP-1.5: the normative *Session evidence* rules OD-1 / OD-2), the
Compromise of rows 1d and 3b and the Expected cell of matrix rows T:1d and T:3b (`confirmed` -> `probable`), and the history;
the other five policy sections are byte-identical to revisions 4.6 and 4.5 (§10, 2026-12-19). Revision 4.6 (manifest
`freeze_manifest_rev4_6.json`, sha256 `4c7bd62a…`) is preserved byte-identical, its design document archived as
`docs/archive/experiment_design_qwen_roles_rev4_6.md`, and is independently verifiable (§1). Revision 4.5 (manifest
`freeze_manifest_rev4_5.json`, sha256 `87018c55…`) is preserved byte-identical, its design document archived as
`docs/archive/experiment_design_qwen_roles_rev4_5.md`. Revision 4.6 changed only row 15d's premise (OC-1), AS-1's scope and the
history (§10, 2026-12-15). This file is **not** part of the frozen package. It traces
the implementation to the frozen text and records every place where the frozen text was silent. Sections 1–7 describe the
**current** state only; the dated history is in §10. Distribution (GitHub) planning is in `docs/github_distribution_proposal.md`.

Current state (2026-12-23): **PROV-1.4 complete - signed off by the user on 2026-12-05** (IP-1..IP-9, rule R-9). **CTX-1.5 complete - signed off by the user on 2026-12-05** (§8, with four explicit interpretations). **AGG-2.4 complete - signed off by the owner on 2026-12-16** against the frozen revision 4.6
(`evaluation/freeze/freeze_manifest_rev4_6.json`; §9; OC-1 closed by revision 4.6 on 2026-12-15; revision 4.5 preserved as history). IP-1, IP-3, IP-5 accepted; IP-6 accepted
conditionally (AGG obligations A-1..A-3, mandatory); IP-9 resolved by rule R-9 (approved and implemented, §4). **COMP-1.5
implemented 2026-12-16** (owner-authorised that day; §11) - **complete; signed off by the owner on 2026-12-19 against the frozen revision 4.7 (manifest `evaluation/freeze/freeze_manifest_rev4_7.json`)**. On 2026-12-17 the owner
amended OD-1 (session creation is not session liveness) and OD-2 (4688 creator session vs target-process session) and accepted
OD-3..OD-7; the correction is implemented (§11). Its two frozen-table discrepancies (FD-1 row 1d / matrix T:1d, FD-2 row 3b /
matrix T:3b) are **RESOLVED by design revision 4.7** (owner-approved 2026-12-17, frozen 2026-12-19: §5.8 *Session evidence*;
those four expectations `confirmed` -> `probable`; nothing else changed). COMP-1.5 was signed off on 2026-12-19 (record corrected 2026-12-21; see §10).
AGG-2.4's sign-off (against revision 4.6) is unaffected: its policy sections are byte-identical in revisions 4.7 and 4.8, as are
COMP-1.5's (signed off against revision 4.7; §5.8 is unchanged in 4.8). TRIAGE-2.4 was implemented on 2026-12-21 (§12; **awaiting
owner sign-off, NOT signed off**). Its discrepancy FD-T1 (row 8c / draft D4) was resolved on 2026-12-22 by **design revision 4.8**
(§12, §10): the four gold expectations are now `medium`; the TRIAGE implementation is unchanged. DL-2.0 is not started.

## 1. Verifying the frozen specification
`build_freeze_manifest.py --check` compares the tree hashes of `aegis/`, `tests/` and `scripts/`, so it fails as soon as authorised
implementation adds code ("CHECK FAILED: changed since the manifest was prepared: ['protected_trees']"). It cannot separate
implementation from tampering, and it is kept unchanged as the historical check. Use instead:

    python -I evaluation/freeze/verify_frozen_spec.py

It checks all four revisions' manifest, record and generator hashes - revision 4.8 (ACTIVE): `freeze_manifest_rev4_8.json`,
built by `build_freeze_manifest_rev4_8.py`; revision 4.7 (history): `freeze_manifest_rev4_7.json`,
`build_freeze_manifest_rev4_7.py`; revision 4.6 (history): `freeze_manifest_rev4_6.json`,
`build_freeze_manifest_rev4_6.py`; revision 4.5 (history): `freeze_manifest_rev4_5.json` and `build_freeze_manifest.py`, whose
hashing functions every revision reuses read-only - then verifies:
- **revision 4.8 (active, strict):** the design document, the six policy sections (all equal revision 4.7), the taxonomy, decision
  table, matrix, the manual review `policy_table_review_rev4_8.md`, drafts v8, builder v8, 37 historical artefacts, the stored
  machine-checked diff audit against the revision-4.7 archive (`diff_audit_vs_rev4_7`: only the Triage cell of row 8c, the Expected
  cell of (TI-U3, D4) / (TI-U3, T:8c), the §5.10 note, §10.1 and the draft-version references, the header and §13.8 may differ; §5.9
  and every other policy section must not) and the strict trees;
- **revision 4.7 history:** manifest, record, builder, review, archive (`docs/archive/experiment_design_qwen_roles_rev4_7.md`),
  drafts v7 and builder v7 byte-identical; the revision-4.7 builder, imported read-only with its design-document path pointed at the
  archive, reproduces every key of the revision-4.7 manifest; `python -I evaluation/freeze/verify_frozen_spec.py --revision 4.7`
  verifies it on its own and labels it HISTORICAL. `build_freeze_manifest_rev4_7.py --check` reads the active document and fails
  by design;
- **revision 4.6 history:** manifest, record, builder, review and archive byte-identical; the revision-4.6 builder, imported
  read-only with its design-document path pointed at the archive, reproduces every key of the revision-4.6 manifest;
  `python -I evaluation/freeze/verify_frozen_spec.py --revision 4.6` verifies revision 4.6 on its own and labels it
  HISTORICAL (not active). `build_freeze_manifest_rev4_6.py --check` reads the active document and fails by design.

The revision-4.6 checks below are unchanged; since 2026-12-19 they run on the revision-4.6 archive:
- **revision 4.5 history:** manifest, record, generator and manual review byte-identical; the archived design document
  reproduces every revision-4.5 hash (document, six policy sections, taxonomy section, decision table, matrix);
- **strictly (fails on any change):** the revision-4.6 design document, every policy-specification section (each must also equal
  revision 4.5's), the taxonomy and the matrix (= revision 4.5), the decision table, the manual review
  (`policy_table_review_rev4_6.md`), drafts v7, builder v7, the 25 historical artefacts, any change outside the declared
  revision-4.6 regions (title and note, row 15d's Combination cell, §13.6, AS-1; row 15d's Verdict / Compromise / Triage / Path
  cells are fixed), and `evaluation/results`, `reports` and `datasets/manifests` against the ORIGINAL protected-tree baseline of
  2026-11-30, which the revision-4.6 manifest carries forward unchanged (never replaced by current hashes);
- **as a report only:** `aegis`, `tests` and `scripts`. For each it lists the files written after the frozen snapshot, says
  whether every pre-existing file is still byte-identical (the tree hash is recomputed without the later files), and whether the
  tree changed since the revision-4.6 freeze (`implementation_trees_at_rev4_6_freeze`: an informational snapshot, not a baseline).

`tests/unit/test_frozen_spec_integrity.py` runs it in pytest (39 cases since revision 4.8), including the historical `--revision
4.7` and `--revision 4.6` modes, a changed revision-4.7 archive / review / drafts v7 / builder v7, a change to §5.9, to row 8c's other cells or to §10.1, a tampered design document, changed revision-4.6 / 4.5 archives and review, a change to another decision-table row,
reverting a corrected expectation or changing another cell of rows 1d / 3b, a change to another matrix row or to the Statement of
T:1d, a change inside §5.8 (COMP hash), an undeclared change outside the approved regions and a changed strict tree.
The verifier is for the working copy: it relies on file modification times and on every strict-tree file being present. A fresh
clone uses `python -I evaluation/freeze/verify_public_clone.py` instead (per-file baseline `public_baseline_rev4_5.json`, proved
against the original manifest and carried forward unchanged by revision 4.6; three declared local-only files reported as NOT
VERIFIED); see `docs/github_distribution_proposal.md`.

## 2. Implementation map
| Policy | Module | Status | Tests |
|---|---|---|---|
| PROV-1.4 (§5.1) | `aegis/evaluation/evidence_policy/prov.py` | **complete; user sign-off 2026-12-05** | `tests/unit/test_prov_policy.py` (169 cases) |
| CTX-1.5 (§5.2) | `aegis/evaluation/evidence_policy/ctx.py` | **complete; user sign-off 2026-12-05** (§8) | `tests/unit/test_ctx_policy.py` (153 cases) |
| AGG-2.4 (§5.4–5.7, §5.11; §5.3 input stage) | `aegis/evaluation/evidence_policy/agg.py` | implemented 2026-12-05; correction passes 2026-12-14 and 2026-12-15; **complete; owner sign-off 2026-12-16** (§9) | `tests/unit/test_agg_policy.py` (565 cases) |
| COMP-1.5 (§5.8) | `aegis/evaluation/evidence_policy/comp.py` | implemented 2026-12-16; OD-1 / OD-2 2026-12-17; revision 4.7 2026-12-19; **complete; owner sign-off 2026-12-19** against revision 4.7 (§11) | `tests/unit/test_comp_policy.py` (367 cases, all passing; no xfail) |
| TRIAGE-2.4 (§5.9) | `aegis/evaluation/evidence_policy/triage.py` | implemented 2026-12-21; accepted by the owner as the project baseline 2026-12-24 (directive; no separate review cycle); FD-T1 resolved by design revision 4.8 (§12) | `tests/unit/test_triage_policy.py` (274 cases, all passing; no xfail) |
| DL-2.0 (§6.1) | `aegis/evaluation/evidence_policy/dl.py`, `pipeline.py` | implemented 2026-12-24; not reviewed by the owner (§13) | `tests/unit/test_dl_policy.py` (60 cases), `tests/integration/test_policy_pipeline_e2e.py` |
| DL-2.0 (§6.1) | — | not started | — |

§12 names `aegis/evaluation/evidence_policy.py`. It is implemented as the package `aegis/evaluation/evidence_policy/` with one
module per policy (same import path, smaller units); no behaviour follows from this layout.

## 3. Current implementation rules where §5.1 is silent (all fail closed)
This is the only interpretation table; the `prov.py` module docstring mirrors it.

| # | Rule as implemented | Code | Status |
|---|---|---|---|
| IP-1 | The fallback candidate is fixed by (host, PID, time) alone: the latest preceding creation record of that PID, **whatever its image**. The image is only a consistency check on that one candidate (equal full path, case-insensitive; equal base names if either side is a bare file name); a mismatch → UNANCHORED, flagged `anchor_image_mismatch`. An intervening termination → UNANCHORED (`anchor_after_termination`) | `anchor`, `images_match` | accepted (2026-12-05) |
| IP-2 | Several equally-latest creation records with different identities for one PID → UNANCHORED (`anchor_ambiguous`) | `anchor` | accepted |
| IP-3 | A task/service BI (host, name) is entailed only if exactly one process identity on the same host, among creation records at or before the task/service record, names it **as a whole name** (IP-5) in its plain or decoded command, and that identity is anchored. Unanchored namers are candidates too. Two or more namers → `service_task_entailment_ambiguous`; one unanchored namer → `service_task_namer_unanchored`; either way the BI keeps its own root | `analyze_provenance` (service/task block) | accepted (2026-12-05) |
| IP-4 | "Target image name" for process access is the base file name with its extension (`lsass.exe`) | `entail(…, "image")` | accepted |
| IP-5 | "Appears literally" = the **whole** artifact appears, case-insensitively, never as part of a longer token; one matcher for every entailment and for the content-hash tie (rules below) | `appears_literally`, `entail`, `content_hash_tie` | accepted (2026-12-05) |
| IP-6 | An authentication BI groups all records of one (target host, source IP, account) and keeps every record's own time; PROV does not window it; windows and pattern roots are AGG's | auth block | accepted conditionally; A-1..A-3 mandatory for AGG-2.4 (§5) |
| IP-7 | An unanchored connection record is a distinct candidate in proxy attribution | proxy block | accepted |
| IP-8 | Creation records sharing (host, PID, start, image) but differing in parent PID or command line → all UNANCHORED, flagged `creation_identity_conflict` | identity block | accepted |
| IP-9 | Rule **R-9**: native identity = Windows ERI, else `(provider, source_record_id)` when the source supplies it; `(provider, record_ref)` = reference identity, never native. Duplicate: same native identity + RRH, or (no native identity) same RRH whatever the `record_ref` → counted once. Collision: same native **or** reference identity, different RRH → every member kept, flagged, never merged; computed over all valid records before duplicate suppression | `event_record_identity`, `CollisionGroup`, identity block | approved and implemented (2026-12-05), §4 |

`appears_literally` boundary rules (IP-5): an occurrence counts only if it is not continued, on either side, by a word character
(letter, digit, `_`) or by `.`/`-` joined to a word character. Per artifact kind: for paths, registry keys, image names and
task/service names a following `\` or `/` also continues the token; for addresses it does not (`\\10.0.0.1\share`,
`http://10.0.0.1:8080/` match). For task/service names a preceding `\` also continues the token (task `\X` is not `\Folder\X`),
and a quoted occurrence must be the whole quoted argument (`"Update"` is not in `"Update Checker"`; `\"…\"` escapes are handled).
Residual IP-3 limit (documented, not fixable without parsing commands): a process whose command contains the **exact** name as a
whole token - including as a word inside a quoted multi-word argument - is a candidate; it is never entailed if any other process
also names it.

## 4. IP-9 - `record_ref` semantics: rule R-9 (approved and implemented 2026-12-05)
**Frozen text, §5.1(1):** "Other records: `(provider, source_record_id)` or `(provider, record_ref)`. Canonical raw-record hash
(RRH) over all fields except `event_uid`, `record_ref`, `dataset`. Duplicate: same ERI and RRH (or, without a native identity,
same RRH) → counted once. Collision: same ERI, different RRH → both kept, flagged, never merged."

**Where the identifiers come from (code inspection):**
| Identifier | Assigned by | Native? |
|---|---|---|
| `record_ref` (`NormalizedEvent`, required; "reference to the original raw record") | ingestion: `repository.ingest_file` → `raw_events:<SQLite rowid>`; drafts v7 → `<dataset>.jsonl#<n>`; tests → `x.jsonl#<uid>` | **no** - an ingestion position, different for every re-import |
| `source_record_id` (`metadata`) | never assigned by AEGIS; present only if the raw source record carries a field of that name (`normalize` copies unknown keys into `metadata`) | yes, when present (drafts v7: 1 of 33 events, the proxy record) |
| `EventRecordID` (`metadata`) | passes through from JSON records; the EVTX reader drops it (gap G-1) | yes, when present |

**R-9 as implemented** (`event_record_identity`, identity block of `analyze_provenance`):
1. Native identity: Windows ERI (computer lower-cased, channel, provider, EventRecordID; all four required); otherwise
   `(provider, source_record_id)` when the source supplies it. Every record also carries its **reference identity**
   `(provider, record_ref)` (`RecordIdentity.reference`), which is never native and never used for duplicates.
2. Duplicate: same native identity and same RRH; or, for a record without a native identity, same RRH whatever its `record_ref`
   → counted once (`res.duplicates` maps it to the representative, the first record in ordering-key order).
3. Collision: same native identity **or** same reference identity, with more than one distinct RRH → every member listed in
   `res.collisions` and `res.collision_groups` (with the identities involved: `windows` / `source` / `reference`), all contents
   kept, never merged. Flag `record_identity_collision` when a native identity collides, otherwise `record_reference_collision`;
   one flag per distinct member set (a pair colliding on both identities gets one flag and both kinds).
4. Collisions are computed over all valid records before duplicate suppression. A member that is itself a duplicate of another
   record is kept through that representative, so its uid can appear in a collision group without being in `res.records`.
5. Output is deterministic and permutation-invariant (records are processed in total ordering-key order).

**Measured outcomes** (non-Windows auth-failure records; tests `test_r9_*`):
| Case | Before R-9 (no / same `source_record_id`) | R-9 (implemented) |
|---|---|---|
| A same record imported from two files (refs differ, content equal) | once / once | once (`duplicates`), no collision |
| B two different records, same provider + `record_ref` | kept, **not flagged** / kept, flagged | both kept; `record_reference_collision` (no srid) or `record_identity_collision` with kinds `reference`+`source` (same srid) |
| C same `record_ref`, content changed | kept, **not flagged** / kept, flagged | as B |
| D same content, different `record_ref` | once / once | once, no collision |
| D′ same content, different `source_record_id` | — / two records | two records, no collision |
| same `record_ref` under two providers | two records | two records, no collision (identity includes the provider) |
| A (R1, X), B (R2, X), C (R2, Y) | B dropped, R2 conflict unseen | B duplicate of A; collision [B, C] on R2 still flagged |

A and D remain indistinguishable without a native identifier (a re-import and two genuinely identical events look the same); R-9
counts them once, which can never create a threshold crossing. Builder v7's helper (`duplicate_status`, frozen) never flags
non-Windows collisions; `prov.py` does - the frozen drafts exercise neither (no draft repeats a native or reference identity), and
their PROV output is unchanged by R-9 (compared before/after on all five drafts: identical apart from the new, empty
`collision_groups` field).

## 5. AGG obligations carried forward from IP-6
PROV keeps one BI per key and every record's own timestamp; two same-key bursts share one observable `AUTH:host|source|account`,
so under I-1 they can never corroborate each other. AGG-2.4 must satisfy, with tests (implemented and tested 2026-12-05, §9):
- **A-1** P1, P1-spray, the 5–9-failure U label and P1S count only records inside their own 10-min / 30-min windows (DC) of the
  record timestamps, never the whole PROV BI; test: the two-burst case gives two P1 instances, not one 20-failure instance.
- **A-2** Authentication pattern roots are per pattern instance (§5.1(3) "authentication patterns → the pattern"), never the PROV
  auth BI root; test: the two P1 instances have different roots and share no record.
- **A-3** I-1 independence between two same-key instances fails on the shared observable; test: two P1 instances on one key
  establish M only through each being M-establishing on its own, never by corroborating each other.

## 6. PROV-1.4 coverage map
Status: **✓** = a named test asserts this exact PROV fact; **partial** = the PROV fact is asserted but part of the item belongs to
another policy or has a named gap; **—** = no PROV-level fact. No decision-table or matrix row is covered at the level of its
verdict, compromise or triage: those need AGG, COMP and TRIAGE, which are not implemented.

### §5.1 clauses
| Clause | Code | Tests | Status / gap |
|---|---|---|---|
| (1) ERI (computer lc, channel, provider, EventRecordID); never EventRecordID alone | `event_record_identity` | `test_windows_identity_needs_…`, `test_same_record_id_in_another_channel_is_distinct` | ✓; real EVTX ingestion lacks EventRecordID (G-1) |
| (1) other records `(provider, source_record_id)` / `(provider, record_ref)` | `event_record_identity` | `test_records_without_native_identity_…`, `test_r9_record_ref_is_a_reference_identity_never_a_native_one`, `test_r9_identities_are_per_provider` | ✓ (R-9: source id native, record_ref reference) |
| (1) RRH excludes event_uid, record_ref, dataset | `raw_record_hash` | `test_raw_record_hash_excludes_only_ingestion_bookkeeping` | ✓ |
| (1) duplicate counted once; collision kept, flagged, never merged | `analyze_provenance`, `CollisionGroup` | `test_reingested_record_…`, `test_collision_…`, `test_r9_case_a_…` (2), `test_r9_cases_b_and_c_…` (4), `test_r9_case_d_…` (2), `test_r9_case_d_prime_…`, `test_r9_a_duplicate_import_cannot_hide_a_collision`, `test_r9_reimport_…`, `test_r9_native_collision_lists_…`, `test_r9_windows_records_colliding_on_both_…`, `test_r9_identity_outputs_are_permutation_invariant` | ✓ |
| (2) ProcessGuid per computer | `_guid_identity` | `test_process_guid_identity_is_per_computer` | ✓ |
| (2) fallback: latest preceding creation of that PID, matching image | `anchor` | `test_fallback_identity_…`, `test_ip1_*` (5 tests, 12 cases) | ✓ |
| (2) no intervening termination | `anchor` | `test_pid_reuse_guard_…` | ✓ |
| (2) UNANCHORED cannot link / anchor / be entailed / corroborate | `anchor`, `entail`, proxy and namer logic | `test_unanchored_*` (5 cases), proxy `only_unanchored`, `test_ip3_…` `only_unanchored` | partial: "corroborate" is AGG |
| (2) 4688 ↔ Sysmon 1 merge: every key, one candidate per side, both records stay | `same_process_start` | merge positive, check skipped, 6 negative keys, ambiguous, bare name | ✓ |
| (3) BI process start | `analyze_provenance` | `test_4688_sysmon1_merge_when_all_keys_match` | ✓ |
| (3) BI network flow (PI, dst IP, port), ≤ 60 s merge | " | `test_network_flow_merges_within_60s_and_splits_after` | ✓ |
| (3) proxy into a flow only with exactly one process (F-6) | " | `test_proxy_attributed_…`, `test_proxy_attribution_fails_closed` (5) | ✓ |
| (3) BI file write (PI, path) | " | `test_entailment_by_decoded_command_…`, `test_m7_…` | ✓ |
| (3) BI file hash (PI, path, hash) | " | `test_file_hash_bi_has_key_pi_path_hash_…` | ✓ |
| (3) BI registry set (PI, key, value) | " | `test_registry_set_entailed_by_key_in_command` | ✓ |
| (3) BI process access (PI, target image) | " | `test_process_access_entailment_…` | ✓ |
| (3) BI authentication window (host, source, account) | " | `test_authentication_bi_groups_one_key`, `test_ip6_*` (2) | partial: windows are AGG (A-1..A-3) |
| (3) BI service/task (host, name) | " | `test_task_*`, `test_ip3_*` (4 tests, 26 cases) | ✓ |
| (3) entailment: literal in plain or decoded command (longest prefix), per artifact kind | `appears_literally`, `command_text`, `longest_decodable_prefix` | entailment tests, `test_ip5_*` (3 tests, 14 cases) | ✓ |
| (3) roots `PI:` / `BI:`; auth patterns → the pattern | `root_for` | root assertions in entailment tests | partial: pattern roots are AGG (A-2) |
| (3) ordering key; permutation invariance | `ordering_key` | `test_outputs_are_invariant_…` (25 shuffles), UTC-offset test | ✓ |
| (3) malformed excluded and counted | `malformed_reason` | `test_malformed_records_…` (2) | partial: schema-invalid raw records are rejected upstream by ingestion |
| (4) file existence / size | `file_existence`, `file_size` | `test_file_existence_sources`, `test_file_size_only_…` | ✓ (EDR-dependent parts) |
| (4) content hash: Sysmon 15 / 29 (PE only) / EDR; never Sysmon 11 | `content_hash` | `test_content_hash_admissibility` (10) | ✓; field names unverified (B-1) |
| (4) download origin = proxy URL, never command URL | `download_origin` | `test_download_origin_…` | ✓ |
| (4) transfer: attributed proxy, 2xx, bytes > 0 | `transfer_confirmations` | `test_transfer_confirmation_…` (5), proxy fail-closed (5) | ✓ |
| (4) process attribution; never name or PID alone | `process_attribution` | `test_unanchored_when_…`, proxy tests | ✓ |
| (4) Sysmon 3 host names never used for exact matching | (destination = IP only) | `test_sysmon3_reverse_dns_host_name_…` | ✓ |
| (4) code signature: no admissible source (B-3) | `code_signature` | `test_code_signature_always_fails_closed_…` | ✓ |
| (4) Sysmon 10 = requested access, never a read | `credential_store_access` | `test_sysmon10_is_an_access_request_never_a_read` | ✓ |
| (4) validated LSASS dump (EDR-dependent) | `validated_lsass_dump` | `test_validated_lsass_dump_…` (8) | ✓ (EDR-dependent, B-2) |
| (4) independent extraction evidence: closed (F-1/F-2/F-3) | `credential_extraction_evidence` | `test_independent_credential_extraction_route_is_closed` | ✓ |
| (4) non-circular content-hash tie | `content_hash_tie` | 2 positive, 9 fail-closed, whole-path test | ✓ |
| (5) EP / OBS / BP; a referenced artifact is not another BI's observable | `evidence_attributes` | `test_evidence_attributes_…`, `test_m7_…`, `test_ip6_*` | ✓ |

### Decision-table rows (§5.10)
| Row(s) | PROV fact the row relies on | Tests | Status |
|---|---|---|---|
| 1a, 12b | Sysmon 10 = requested access; access BI attributed to the source PI | `test_sysmon10_…`, `test_process_access_entailment_…` | ✓ |
| 1b | access observable = target image (CTX matches approved_access_targets) | `test_process_access_entailment_…` | partial: matching is CTX |
| 1c | access attributed via SourceProcessGuid | same | partial: descendant linkage is AGG/CTX |
| 1d, 1f | validated dump (EDR-dependent) | `test_validated_lsass_dump_…` | 1f ✓; 1d partial (follow-on is COMP) |
| 1g | Sysmon 11 `lsass.dmp` is not a validated dump | same (row 1g case) | ✓ |
| 1h | extraction route closed; account/host follow-on is not evidence | `test_independent_credential_extraction_…` | ✓ |
| 1e | — (command-only S1 is taxonomy/AGG) | — | — |
| 2a, 2b, 2c, 3a, 3c | auth BI keys; de-duplicated records | auth tests, dedup tests, `test_draft3_…_draft1_one_auth_key` | partial: windows and thresholds are AGG (A-1) |
| 3b | — (logon-session linkage is COMP) | — | — |
| 4a | — | — | — |
| 4b | longest decodable prefix; fallback identity (draft 3) | `test_longest_validly_decodable_prefix_…`, `test_draft3_…` | partial: the §5.11 "not fully decodable" flag is AGG |
| 4c, 12a, 7a | distinct roots and observables for unrelated BIs | `test_non_entailed_bi_…`, `test_evidence_attributes_…` | partial: independence is AGG |
| 6a–6d, 10, 11a, 11b | — (CTX / telemetry inventory) | — | — |
| 7b, 7c | write and task registration: distinct roots and observables (M-7) | `test_m7_…` | ✓ (PROV part) |
| 8a, 8c, 8e, 8f, 8h | destination observable `OBS:<ip>` | `test_non_entailed_bi_…`, `test_sysmon3_reverse_dns_…` | partial: TI is CTX |
| 8b, 8d | no admissible signature source | `test_code_signature_…` | ✓ (PROV part) |
| 8g | destination and path entailed; transfer confirmed; Sysmon 29 tie | `test_hash_tie_positive_sysmon29_…`, entailment tests | partial: test does not assert that the tied hash and the flow are one BI (I-4 linkage is AGG) |
| 9a, 9i | attribution, transfer, one PI root (draft 5) | `test_draft5_matches_the_frozen_draft_facts`, download tests | ✓ |
| 9b, 9c, 9d, 9j | destination observable | as 8a | partial: TI is CTX |
| 9e | EDR tie, EDR-dependent | `test_hash_tie_positive_edr_is_edr_dependent` | ✓ (EDR-dependent) |
| 9f, 9g, 9h, 15b, 15c, 15e | — (execution and harm are COMP) | — | — |
| 9k | untied hash (Sysmon 29 for .ps1; other path) | `test_hash_tie_fails_closed`, `test_ip5_hash_tie_…` | ✓ |
| 9l, 9m | ambiguous proxy: unattributed, no transfer | `test_proxy_attribution_fails_closed` (rival_process) | ✓ (attempted state is COMP) |
| 13a, 13b | — (parent/child is AGG; PROV only keeps parent PID) | — | — |
| 14a, 14b, 14c | persistence record is its own BI, entailed by the schtasks child, distinct from the parent's start | `test_m7_…`, `test_task_command_…` | partial: 30-min window and descendant link are AGG |
| 14d | task BI entailed by its command (E9) | `test_task_command_and_its_4698_record_are_one_root`, `test_ip3_*` | ✓ |
| 15a, 15d | transfer confirmation; separate PIs | download tests | partial: download linkage is COMP |

### Consistency-matrix rows (§5.12)
| Rule (case) | Tests | Status |
|---|---|---|
| PROV-ATTR (9l, 9m) | `test_proxy_attribution_fails_closed` | ✓ PROV part |
| IND-I1 (14d) | `test_task_command_and_its_4698_record_are_one_root` | ✓ PROV part |
| IND-I1 (4c) | `test_non_entailed_bi_…`, `test_evidence_attributes_…` | partial |
| IND-M7 (7b) | `test_m7_…` | ✓ PROV part |
| IND-I2f (9k), IND-I2f (9e) | tie tests | ✓ PROV part (9e EDR-dependent) |
| IND-I4 (8g) | `test_hash_tie_positive_sysmon29_…` | partial (one-BI linkage not asserted) |
| IND-I3 (8h), IND-I2 (9c, 13b), IND-I2a/e (9b, 9j), TI-* rows | destination observable | partial (TI is CTX) |
| CTX-SIG (8d), TI-U1 (8b) | `test_code_signature_…` | ✓ PROV part |
| S1 (1a, 1g, 1f, 1h, 1d) | Sysmon 10, dump and extraction tests | ✓ PROV part (1d follow-on COMP) |
| S1 (1e) | — | — |
| COMP-R5 (D5) | `test_draft5_…` (transfer only from the proxy record) | partial: execution is COMP |
| P1, P1S (2a, 2b, 2c, D1, 3a, 3b) | auth tests | partial (A-1..A-3) |
| all other rows (SP-*, P4, CTX-*, COMP-EXEC/DL/PREC, TRI-*, V3b) | — | — (no PROV fact beyond process identity) |

## 7. Outstanding gaps and dependencies (not concealed)
- **G-1 EVTX ingestion lacks `EventRecordID`.** `aegis/security/log_parser.py::evtx_xml_to_record` (Phase 1, unchanged) reads only
  EventID, Channel, Computer, TimeCreated and Provider. Real EVTX records therefore have no native identity under PROV and are
  de-duplicated by raw-record hash only. Fixing it is a Phase 1 change that needs approval.
- **Field names (B-1, B-4).** All Sysmon field names in `prov.py` are unverified assumptions, kept as constants (`F_*`) in one place.
- **EDR (B-2).** Every EDR-based result carries `edr_dependent=True`; EDR-dependent cases stay excluded from held-out authoring.
- **Code signature (B-3).** `code_signature` always fails closed.
- **AGG obligations A-1..A-3** (§5): implemented and tested in AGG-2.4 (§9).
- **Malformed = schema-invalid.** `analyze_provenance` takes `NormalizedEvent` objects (already schema-valid) and excludes records
  without a usable timezone-aware timestamp; schema-invalid raw records are rejected upstream by the existing ingestion.
- **Parallel, not duplicated.** Builder v7 (frozen) contains draft-validation versions of some PROV helpers (they differ from
  `prov.py` on IP-1 and on non-Windows collisions; the frozen drafts exercise neither difference); it builds every draft on import,
  so the package cannot import it; tests cross-check against the frozen drafts' facts. `event_correlator.py::
  correlate_process_network` (PID-only linkage, Phase 1/3 legacy pipeline) is intentionally unchanged.
- `prov.py` imports the private regular expression `_ENC` from `aegis/security/process_analysis.py` so that the prefix decode uses
  exactly the same token rule as `decode_encoded_command`.

## 8. CTX-1.5 (§5.2) - implemented, reviewed and signed off 2026-12-05
### Sign-off (user, 2026-12-05)
CTX-1.5 is **approved and signed off**, with these explicit interpretations:
1. **F-2 accepted.** A destination outside a declared `approved_destinations` list gives CONTRADICTED with RF6 on the destination
   observable; the approved process itself remains FULL.
2. **NOT_APPROVED outranks CONTRADICTED.** A rejected or otherwise non-approved change record does not generate RF7 merely because
   another dimension mismatches. NOT_APPROVED is never legitimate authorisation and never evidence of benign activity.
3. **Bare installer file names** match by base name (frozen draft 4, PROV `images_match`). Limitation kept: base-name matching does
   not establish full-path identity.
4. **Unlisted paths under a declared `approved_paths`** are case-3 activity, without RF7 on the approved process itself.
`ctx.py` is now frozen for the remaining policies: change it only for a demonstrated regression, with a narrowly documented
correction. The CTX obligations C-1..C-6 are mandatory for AGG-2.4.

Module `aegis/evaluation/evidence_policy/ctx.py` (entry point `analyze_context(ProvenanceResult)`); tests
`tests/unit/test_ctx_policy.py` (64 test functions, 153 cases); 33 mutations of the authorisation and fail-closed rules (18 original +
15 reverting the review corrections), each compiled and each caught by a failing behavioural test (none by a syntax error).
CTX produces facts only (results, dimensions, coverage, explanation scope, TI tiers, vendor-list results, gaps, inventories);
verdict, compromise and triage remain AGG / COMP / TRIAGE.

**Inputs.** Context records are kept PROV records whose `category` is one of the nine kinds of §5.2.1 (eight rows; gap and
inventory share one); their fields are read from `metadata` (AEGIS synthetic schemas, AS-2; drafts v7 field names where defined).
Reused from PROV, never recomputed: de-duplication and collisions (R-9), process identities and the 4688 ↔ Sysmon 1 merge,
behaviour instances and their process keys, `appears_literally` (IP-5), the task-name forms of IP-3, `content_hash` and
`content_hash_tie`, proxy attribution, `images_match`, and the always-failing `code_signature` (B-3).

### Clause → code → tests
| §5.2 clause | Code | Tests | Status |
|---|---|---|---|
| 5.2.1 the nine context kinds only; excluded kinds are not evidence | `CONTEXT_KINDS`, `_kind` | `test_context_kinds_are_exactly_the_frozen_list` | ✓ |
| 5.2.1 required fields per kind; missing/unparsable → DEFECTIVE (change) / low (TI) / still a gap / no statement (inventory) | `REQUIRED_FIELDS`, `_change_defects`, `_missing_required` | `test_missing_or_unparsable_required_field_is_defective` (6), TI defective cases, gap/inventory tests | ✓ |
| 5.2.1 field provenance (D-12) | builder v7 only (synthetic-record authoring check) | - | not a runtime rule |
| 5.2.2 undeclared / not-observable dimension is never a wildcard | `_decide` | dimension matrix (20), wildcard test | ✓ |
| 5.2.2 process start: status, host, window, mechanism, principal, independent telemetry (R-7), exact action identity (content hash via `approved_content_ref`; command_exact; installer image) | `change_vs_process`, `_action_result`, `executed_content` | `test_full_requires_…`, `test_each_dimension_failure_…` (20), `test_command_exact_and_installer_image_actions`, `test_several_actions_…`, window/case tests | ✓ (4104 not read: B-4) |
| 5.2.2 network flow / file write / registry / service-task: PI FULL + entailed (matched text only) or listed; declared destination list omitting it → CONTRADICTED + RF6 | `_covered_by`, `_side_effect`, `_approved_texts`, `rf6_observables` | `test_ci7_…` (6), `test_command_exact_beside_…`, `test_rows_8g_and_9i_…`, `test_listed_destination_and_path_…`, `test_row_14c_…`, `test_side_effects_of_a_partial_process_…` | ✓ |
| 5.2.2 process access: explicitly listed only | `_covered_by` | `test_row_1b_access_target_must_be_explicitly_listed` (5) | ✓ |
| 5.2.2 authentication: host, window, account, source | `change_vs_auth` | `test_authentication_dimensions` (8) | ✓ |
| 5.2.2 vendor list is not a coverage source | (no coverage path from `endpoint_reference`) | vendor-list tests | ✓ |
| 5.2.2 ConfigMgr corroboration: name only; mismatch → CONTRADICTED; status not linkable | `_corroboration` | `test_configmgr_corroboration_by_name_only` (5), `test_configmgr_records_never_supply_exact_identity` | ✓ |
| 5.2.2 results and effects FULL / PARTIAL / CONTRADICTED (RF7) / UNRELATED / NOT_APPROVED / DEFECTIVE | `_decide`, `EFFECT`, `rf7_roots`, `context_defect` | dimension matrix, `test_contradicted_carries_rf7_…`, `test_ci1_…` (6), DEFECTIVE tests | ✓ |
| 5.2.2 contested record → DEFECTIVE | contest block (CI-2) | `test_contested_context_records_are_defective` | ✓ |
| 5.2.2 PPV never established (B-3); signature fields never read | `process_provenance` | `test_signature_fields_on_telemetry_are_never_read_…` | ✓ |
| 5.2.2 fail-safe asymmetry (defective/partial never benign; defective TI low; defective gap counts) | `_decide`, `assess_ti`, `gap_overlaps` | PARTIAL/DEFECTIVE tests, TI defective, `test_row_10_…` | ✓ |
| 5.2.3 step 1 exact and relevant: ipv4 on the named connection/proxy record; sha256 on a tied content-hash record; other types low | `assess_ti` | `test_ti_four_steps` (20), `test_ti_sha256_needs_a_tied_content_hash_record`, `test_ti_matched_on_a_reimported_copy_…` | ✓ |
| 5.2.3 step 2 external basis, original first seen, reference, strictly before | `assess_ti` | `test_ti_four_steps` (step-2 cases) | ✓ |
| 5.2.3 step 3 tiers, real-day ages, last_seen ≥ event = age 0 | `assess_ti` | `test_ti_age_limits_…` (5) | ✓ |
| 5.2.3 step 4 corroboration-grade vs unverified | `assess_ti` | `test_ti_four_steps` | ✓ |
| 5.2.3 several records per observable; shared cap | `summarise_ti` (CI-10) | `test_ti_per_observable_…` | ✓ |
| 5.2.3 vendor list authentic / current / applicable / exact; mitigates medium only; never S2; not an authorisation | `assess_vendor_list`, `vendor_list_mitigates` | `test_row_8d_…`, `test_row_8b_…`, `test_vendor_list_not_covering` (7), `test_vendor_list_applicable_but_…_rf6`, `test_row_8h_…` | ✓ (applicability unreachable: B-3) |
| 5.2.4 cases 1-3: FULL AU, explained side effects, case-3 candidates (same PI, descendants); exact approved command for RF1/RF2 | `ExplanationScope`, `descendants`, `_parent_key` | `test_rows_7b_…`, `test_row_7c_…`, `test_rows_7a_and_12a_…`, `test_row_1c_…`, `test_descendant_linkage_…` | partial: logon-session attribution not evaluated; "M established independently" and `conflicting` are AGG |
| 5.2.4 case 4: contradicted / unrelated / partial / defective explain nothing | no explanation scope without FULL | PARTIAL/DEFECTIVE tests | ✓ |
| 5.2.5 content link is the only exact identity; hash equality is content equality only | `_action_result` | name-only, tampered-text, hash tests | ✓ |
| 5.2.1 listing fields of approved actions must be lists of strings | `_change_defects`, `LISTING_FIELDS` | `test_malformed_listing_field_…` (3) | ✓ (review F-3) |
| 5.2.2 contested ConfigMgr records never count for corroboration | `_corroboration` | `test_contested_configmgr_approval_…` | ✓ (review F-4) |
| 5.2.2 fail-safe: defective gap (incl. reversed window, malformed list) counts; inventory voided by an overlapping gap | `analyze_context` gaps, `gap_overlaps`, `inventory_complete` | `test_reversed_gap_window_…` | ✓ (review F-6, F-7) |
| 5.2.3 unparsable sharing → defective (low); shared observable never corroboration-grade | `assess_ti`, `summarise_ti` | `test_ti_unparsable_…` (5), `test_ti_any_shared_…` | ✓ (review F-8, F-9) |
| 5.2.4 case 3 attribution exposed (same PI / descendant); RF7 on AU's root exposed | `ExplanationScope.case3_attribution`, `rf7_on_root` | `test_open_case_a_…`, `test_open_case_b_…`, `test_conflicting_authorisations_…` | ✓ (review F-11; session route not evaluated) |
| 5.2.3 vendor list: FileVersion (B-1) never decides without a signature (B-3) | `assess_vendor_list`, `unverified_inputs` | `test_open_case_c_…` (5) | ✓ (review F-12) |
| 5.2.2 authentication `approved_sources` only narrows | `change_vs_auth` | `test_open_case_d_…`, `test_authentication_dimensions` (8) | ✓ |
| ordering and permutation invariance | sorted outputs over the PROV result | `test_outputs_are_invariant_under_input_permutation` (20 shuffles) | ✓ |

### Decision-table rows and matrix rules (CTX part only)
| Rows | CTX fact asserted | Matrix rules |
|---|---|---|
| D2, 6a | FULL with every frozen dimension; corroboration name-consistent; status not linkable | CTX-EXPL |
| 1b, 9i, 8g, 14c | side effects entailed / explicitly listed are covered and explained (case 2) | CTX-EXPL, IND-I4 (CTX part) |
| 7b, 1c | case-3 candidates attributed to the FULL action (same PI, descendant) | CTX-CONF, IND-M7 |
| 7c, 7a, 12a | activity of unrelated roots is outside the action's scope | CTX-CONF |
| D5, 3c, 6b | PARTIAL: no effect, not a defect | CTX-PART |
| 6c, 6d | name-only approval DEFECTIVE; content not observable PARTIAL | CTX-CM |
| 12b, 1a | DEFECTIVE / UNRELATED change records explain nothing | CTX-DEF |
| 8a, 9d, 8e, 8f, D4, 8c | TI high (S2) / corroboration-grade / unverified; list not current | TI-R6, TI-R4, TI-U3 |
| 8b, 8d | list never mitigates S2; mitigation needs an admissible signature | TI-U1, TI-VL, CTX-SIG |
| 9b, 9c, 9j, 9k, 9e, 9m | TI grade; circular TI low; untied hash low; EDR tie EDR-dependent; TI on the PI's own connection survives proxy ambiguity | IND-I2a, IND-I2, IND-I2e, IND-I2f, PROV-ATTR |
| 8h | RF6 from an applicable list that does not list the destination, on the TI's observable | IND-I3 (CTX part) |
| D3, 4b, 10 | gap overlaps the activity; defective gap still counts | TRI-VIS (CTX part) |
| 11a, 11b | inventory complete / incomplete | V3b (CTX part) |
No row's verdict, compromise or triage is asserted: those need AGG-2.4, COMP-1.5 and TRIAGE-2.4.

### Adversarial review 2026-12-05 - corrections (all fail closed; PROV, frozen files and drafts v7 results unchanged)
| # | Finding (more permissive than, or inconsistent with, the frozen text) | Correction | Tests |
|---|---|---|---|
| F-1 | CI-1 put an action defect before CONTRADICTED: a definite principal or ConfigMgr mismatch next to a name-only/missing-content action gave DEFECTIVE, suppressing RF7 (§5.5: RF7 always raises triage; a context defect only with an unexplained indicator) | CONTRADICTED outranks an action defect; new `CoverageResult.context_defect` keeps the defect | `test_ci1_a_definite_mismatch_outranks_an_action_defect_and_the_defect_is_kept` (6) |
| F-2 | CI-7 never produced RF6 for a FULL process's flow to a destination outside a **declared** `approved_destinations`, although the §5.2.2 results table gives CONTRADICTED "(RF6 if the mismatch is a destination)" and §5.5 defines RF6 as "destination outside an applicable allow-list" | such a flow is CONTRADICTED with RF6 on `OBS:<destination>` (`DerivedCoverage.rf6_observable`, `listing`; `ContextResult.rf6_observables()`); AU stays FULL (RF6's root is the observable) and the flow stays a case-3 candidate; undeclared lists give no RF6; paths/keys/names/access targets stay case-3 only (§5.2.4 example) | `test_ci7_destination_outside_a_declared_approved_destinations_gives_rf6` (5), `test_ci7_no_rf6_from_a_partial_process_or_for_paths` |
| F-3 | a malformed listing field (`approved_destinations` / `approved_paths` / `approved_access_targets` not a list of strings) was silently read as an empty list | the change record is DEFECTIVE (unparsable field) | `test_malformed_listing_field_makes_the_change_record_defective` (3) |
| F-4 | contested ConfigMgr approval records still counted as "Approved by a non-author", which could turn a corroboration `mismatch` (CONTRADICTED) into `name_consistent_not_exact` (no effect) | contested records are excluded like defective ones | `test_contested_configmgr_approval_never_supports_corroboration` |
| F-5 | side effects were also "entailed" by a `command_exact` written next to a content reference, although only the content was compared with the process (§5.2.2: entailed by the approved **exact** action) | entailment only from the text whose identity was matched | `test_command_exact_beside_a_content_reference_entails_nothing` |
| F-6 | a gap record with `gap_end` before `gap_start` was not defective and overlapped nothing (fail-safe asymmetry: a defective gap still counts) | reversed / missing / unparsable window or malformed `missing` -> defective, counts at every time on its host | `test_reversed_gap_window_is_defective_and_still_counts_and_gaps_void_inventories` |
| F-7 | CI-12: `inventory_complete` ignored gap records, so a contested positive statement could be reported | it returns nothing when any gap (defective included) overlaps the host and window; `gap_overlaps` also accepts an interval | same test |
| F-8 | TI `shared_infrastructure` given as e.g. the string `"true"` was read as "not true" (medium possible) instead of an unparsable required field (defective -> low) | not true/false/null -> defective, low | `test_ti_unparsable_shared_infrastructure_is_a_defective_record` (5) |
| F-9 | CI-10 inconsistency: a capped high match became unverified, but a direct medium corroboration-grade match stayed corroboration-grade while another record for the observable said shared = true (could contribute to M) | any shared-true record makes a medium observable unverified | `test_ti_any_shared_record_makes_the_observable_unverified` |
| F-10 | mechanism and installer images were compared by base name even when the approval gives a full path | PROV `images_match` (full path vs full path; bare name by base name - frozen draft 4 uses the bare `bvsetup.exe` and records `action: mismatch`, so bare names stay valid) | `test_mechanism_and_installer_full_paths_compare_as_full_paths` |
| F-11 | explanation scopes did not say whether AU's root also carries RF7 from another record, nor how each case-3 BI is attributed | `ExplanationScope.rf7_on_root`, `case3_attribution` (`same_pi` / `descendant:<key>`) | `test_conflicting_authorisations_…`, `test_open_case_a_…` |
| F-12 | vendor-list results did not disclose that `version_current` rests on the unverified FileVersion field name | `VendorListAssessment.unverified_inputs` | `test_open_case_c_…` (5) |
Rejected tightening: treating a bare `installer_image` as name-only (DEFECTIVE) contradicts frozen draft 4 and was reverted.

### CTX interpretations CI-1..CI-12 - audit (each fails closed; also in the module docstring)
| CI | Frozen clause | Established by the spec | Left unspecified | Implementation (after review) | Tests | Assessment |
|---|---|---|---|---|---|---|
| CI-1 | §5.2.2 results table | the condition of each result; DEFECTIVE includes missing/unparsable fields, contested records, content missing/ambiguous/unreproducible, name-only action | order when several conditions hold | record defect/contest -> DEFECTIVE (no dimension can be evaluated; applies to every BI) > NOT_APPROVED > UNRELATED > CONTRADICTED > action DEFECTIVE > PARTIAL > FULL; `context_defect` always reported | dimension matrix (20), `test_ci1_…` (6), `test_missing_or_unparsable_…` (6), `test_malformed_listing_…` (3) | necessary; conservative after F-1. NOT_APPROVED > CONTRADICTED is implied by the table (status is itself a declared dimension); a rejected record with a further principal mismatch therefore gives no RF7 - residual reviewer choice |
| CI-2 | §5.2.2 DEFECTIVE "contested record" | contested -> DEFECTIVE | what "contested" means | PROV collision group (R-9) or same business key with different content; contested ConfigMgr records never count (F-4) | `test_contested_context_records_are_defective`, `test_contested_configmgr_…` | necessary, conservative |
| CI-3 | §5.2.2 "∈ scope_hosts / mechanism_images / scope_principals / approved_sources", "listed" | membership; "never a wildcard" | comparison semantics | case-insensitive exact host/principal; `images_match` for mechanism/installer (F-10); exact paths/keys/names (task name with/without leading `\`, as PROV IP-3); canonical IPv4; no wildcard/prefix/CIDR | wildcard test, window/case test, `test_mechanism_and_installer_…`, `test_open_case_d_…`, `test_listed_destination_…` | necessary. Residual risk: a bare-name installer approval (permitted by draft 4) matches that file name in any directory; every other dimension (host, window, mechanism, principal, R-7) is still required |
| CI-4 | §5.2.2 FULL "every required dimension … observable" + PROV IP-8 | FULL needs all dimensions | whether an UNANCHORED start can be FULL | process identity not observable -> PARTIAL | `test_unanchored_process_start_cannot_be_full` | necessary, conservative |
| CI-5 | §5.2.2 "decoded command text, or a 4104 record"; §5.2.5 A1 | executed-content hash comparison | what counts as decoded | only a fully decodable `-EncodedCommand` (whole quanta, strict alphabet, even bytes, UTF-16-LE); 4104 not read (B-4) -> not observable -> PARTIAL | `truncated_payload`, `content_not_observable`, `test_executed_content_…` | necessary, conservative (row 6d) |
| CI-6 | §5.2.1 `approved_actions[…]` (a list) | several actions may be declared | which action decides | match > defective > not_observable > mismatch; a mismatch of one action does not contradict when another could be the one that ran | `test_several_actions_best_result_counts` | necessary; conservative (no RF7 without a definite contradiction; defect kept) |
| CI-7 | §5.2.2 rows 2-4, results table "(RF6 if the mismatch is a destination)"; §5.2.4 example | coverage needs FULL PI + entailed or listed; the example keeps AU explained with a non-entailed write | result of a not-covered side effect | not covered -> case-3 candidate, AU stays FULL; flow outside a declared `approved_destinations` -> CONTRADICTED + RF6 (F-2); entailment only from the matched text (F-5); file-hash BIs use the file-write row | `test_ci7_…` (6), `test_rows_8g_and_9i_…`, `test_listed_destination_…`, rows 7b/1c/14c | necessary; conservative after F-2/F-5. Unlisted paths with a declared `approved_paths` give no RF7 on AU (would contradict the §5.2.4 example) |
| CI-8 | §5.2.4 case 3 "same PI, descendant PI, AU's logon session" | three attribution routes | how descendants are found | PROV identities: unique anchored parent, consistent parent image, no termination in between; logon session `not_evaluated` | `test_descendant_linkage_…`, rows 7b/7c/1c, `test_open_case_a_…`, `test_open_case_b_…` | necessary; a failed link leaves the BI unattributed - never explained (AGG: V1 rather than V2, the more severe verdict) |
| CI-9 | §5.2.2 authentication "window" | time ∈ window | BIs with several records | every record inside the window | `test_authentication_dimensions` (`one_outside_window`) | conservative |
| CI-10 | §5.2.3 "highest tier counts, capped at medium if any marks shared infrastructure true"; step 4 "shared_infrastructure explicitly false" | cap rule; grade rule per record | grade of a capped/shared observable | any shared-true record: high -> medium, medium -> unverified (F-9); unparsable sharing -> defective low (F-8) | `test_ti_per_observable_…`, `test_ti_any_shared_…`, `test_ti_unparsable_…` (5) | necessary; consistent after F-9 |
| CI-11 | §5.5 RF6; §5.2.3 "Otherwise NOT_COVERING … no RF6"; manual review row 8h | RF6 = destination outside an applicable allow-list; row 8h derives RF6 from an applicable current list | the result when only "exact" fails | authentic + current + applicable, destination not listed -> CONTRADICTED + RF6; other failures -> NOT_COVERING | `test_vendor_list_applicable_but_…_rf6`, `test_row_8h_…` | literal tension with the §5.2.3 sentence, resolved by row 8h; adds an adverse flag only; unreachable while B-3 stands |
| CI-12 | §5.2.1 inventory "host, sources present, start, end"; §5.7 V3b | the inventory is V3b's positive statement for host and window | field names, tokens, gap interaction | `present` / `inventory_start` / `inventory_end`; tokens `process_creation_command_line`, `network`, `file`; one non-defective uncontested record covering the whole window; void when any gap overlaps (F-7) | rows 11a/11b test, `test_reversed_gap_…` | necessary (synthetic schema, AS-2); conservative after F-7. Inventories are not combined across records (no statement) |

### Open cases - findings
- **A. Approved script spawning a child.** CTX exposes `descendant_process_keys`, per-BI `case3_attribution`, `exact_command` and,
  through the coverage record (`context_uid`, `linked_action`), the approved content. The child's start and BIs are never
  explained and the child is never FULL through AU's approval (`test_open_case_a_…`, rows 7b/1c). Whether the child is
  "consistent with the exact authorised action" is left to AGG (§5.2.4, §5.7). A BI that PROV cannot attribute to any process
  (e.g. a task named by two processes, IP-3) has no process key and is not attributed to AU - never explained.
- **B. Logon session.** Not evaluated (`logon_session_attribution = "not_evaluated"`); no session field is read. Missing linkage
  cannot create FULL (no dimension uses it) and cannot explain anything (explanation needs a FULL record covering that BI); a
  session-only-linked BI stays unattributed, so AGG would treat it as unlinked activity (`test_open_case_b_…`). Limitation:
  V2 `conflicting` cannot be reached through the logon-session route.
- **C. FileVersion (B-1) and vendor lists (B-3).** Without an admissible signature `publisher` is not observable, so every list is
  NOT_COVERING: no mitigation, no RF6, whatever FileVersion says (absent, current, old, garbage, empty: `test_open_case_c_…`).
  The value can only change the descriptive limitation sub-label; both labels are a reference-data visibility limitation
  (§5.2.3). `unverified_inputs` discloses the field. The draft-4 `version_current: mismatch` is reproduced as frozen.
- **D. `approved_sources`.** Named only in the authentication row; read as an optional change-record field. It is never consulted
  for process starts (`test_open_case_d_…`); for authentication it is one more required dimension (undeclared -> PARTIAL;
  malformed -> DEFECTIVE; canonical-IPv4 equality only, no CIDR/wildcard). It can only narrow authorisation; without it an
  authentication BI can never be FULL.

### What AGG-2.4 must consume from CTX (obligations C-1..C-6, in addition to PROV's A-1..A-3)
- **C-1** FULL coverage of AU explains nothing while `ExplanationScope.rf7_on_root` is true (§5.5: an uncovered RF blocks
  explanation of its root).
- **C-2** case-3 candidates (`case3_candidate_bi_ids`, `case3_attribution`) are never explained by CTX; "consistent with the exact
  authorised action", M on case-3 activity and V2 are AGG's.
- **C-3** `context_defect = true` is a context defect on that record (visibility limitation) whatever the result.
- **C-4** RF6 roots are `rf6_observables()` (change-record destinations and applicable vendor lists), counted once with TI and RF4
  per destination observable (I-3).
- **C-5** every NOT_COVERING vendor list is a reference-data visibility limitation, whatever its sub-label; `unverified_inputs`
  never changes a decision.
- **C-6** V3b needs `inventory_complete(...)` (gap-aware) **and** the other §5.7 V3b conditions; `gap_overlaps` (defective gaps
  included) feeds TRI-VIS.
Also consumed: `coverage` (FULL = legitimate authorisation; CONTRADICTED = RF7 on the root; DEFECTIVE = context defect),
`derived`, `explanation_scopes` (`exact_command` for RF1/RF2 coverage), `ti` / `ti_by_observable` (tier, grade, S2, EDR
dependence), `vendor_lists` (MITIGATES medium only).

### Remaining limitations (nothing concealed)
- Blockers unchanged: B-1 (Sysmon field names, incl. FileVersion), B-2 (EDR: EDR-dependent TI ties flagged), B-3 (no signature
  source: PPV and vendor-list applicability never established), B-4 (4104 not read). No native Sysmon, EDR, 4104 or signature
  field was added.
- Former residual reviewer choices - NOT_APPROVED outranking CONTRADICTED (CI-1), bare-name installer images (CI-3, draft 4), no
  RF7 on AU for unlisted paths under a declared `approved_paths` (CI-7, §5.2.4 example) - were accepted at sign-off.
- Logon-session attribution not evaluated (open case B).

## 9. AGG-2.4 (§5.4-§5.7, §5.11) - implemented 2026-12-05; consolidated correction pass 2026-12-14; acceptance-review pass F1-F4 2026-12-15; row-15d fixture revised for design revision 4.6 (OC-1) 2026-12-15; signed off by the owner 2026-12-16
### Sign-off (owner, 2026-12-16)
AGG-2.4 is **complete and signed off**, against the active frozen specification revision 4.6 (manifest
`evaluation/freeze/freeze_manifest_rev4_6.json`, sha256 `4c7bd62a…`; record `freeze_record_rev4_6.json`). Revision 4.5 is preserved
as history. OC-1 is CLOSED through revision 4.6. Validation at sign-off (as documented in §10, 2026-12-15): full suite 1,085 passed / 1 skipped; 97 in-memory mutations: 95 caught, 2 equivalent (G46, X7); all 61 decision-table rows and all 72 consistency-matrix rows validated.
Clean-clone test r7 (6 clones): the frozen-spec verifier exited 0 in all six; pytest 1081 passed / 5 skipped in five clones,
while c2 (no `AEGIS_ROOT`, clone directory not named `AEGIS`) had the documented directory-name failure
`test_default_root_is_project_dir_on_e` (1080 passed / 5 skipped / 1 failed). Change `agg.py` only for a demonstrated regression.
The sign-off does not authorise COMP-1.5, TRIAGE-2.4 or DL-2.0.

Module `aegis/evaluation/evidence_policy/agg.py` (entry point `analyze_aggregation(ProvenanceResult, ContextResult, proposals)`);
tests `tests/unit/test_agg_policy.py` (126 test functions, 565 cases). AGG decides the verdict and the facts COMP-1.5 and
TRIAGE-2.4 will consume; it never decides compromise or triage. PROV and CTX outputs are authoritative inputs and are not
recomputed (`ctx.py`, `prov.py` and their tests are byte-identical to the signed-off versions).

**Input stage (§5.3, frozen taxonomy).** No policy section of the manifest owns §5.3; AGG step 1 consumes *supported* labels, so the
call-level rules (≤ 3 labels; unknown label or schema-invalid output -> failed call, no labels) and the 16 support rules are
implemented as AGG's input stage (`validate_proposal`, `support`). Label PROPOSALS are inputs (`GroupProposal`: the group's
records and labels) - from DL-2.0 (condition D0; not implemented) or a model. No LLM is consulted. The taxonomy hash
(`TAXONOMY_SHA256`) equals the manifest's canonical JSON hash.

### Clause → code → tests
| Clause | Code | Tests | Status |
|---|---|---|---|
| §5.3 call-level rules | `validate_proposal` | `test_call_level_rules` (5), `test_failed_calls_drop_every_label_…` | ✓ |
| §5.3 support rules (16 labels) | `support`, `_s1_bases` | `test_support_rules` (44, incl. F-1 and X11 cases), rows 1a-1h | ✓ (F-1: ingress "command" basis on the process start only) |
| §5.3 alternatives PROV cannot evaluate (4720; 4728/4732/4756; 1102/104; 5861; logon + 7045/4697 "from the same source") | `UNEVALUABLE_EVENTS`, `_unevaluable` | `test_unevaluable_support_rules_block_benign` (7), `test_unevaluable_lateral_movement_and_controls` | ✓ (AI-2, D-3) |
| §5.3 several labels on one group = one indicator; `known_malicious_indicator` adds nothing (I-6, D-11) | label-indicator loop (one indicator per GROUP, `roots`) | `test_several_labels_on_one_group_…`, `test_one_indicator_per_support_group`, `test_multi_root_indicator_uses_all_roots` | ✓ (AI-1, D-5, Q7) |
| §5.3 credential_dumping S1, basis a / b / c recorded | `_s1_bases`, `Indicator.s1_bases`, `s1_allow_list` | rows 1a, 1d-1h, 12b tests; `test_s1_allow_list_unavailable_…` | ✓ (AI-3, D-4: allow-list NOT verified) |
| §5.4 P1, P1-spray, P1S; 5-9 U | `_windows`, auth block | rows 2a-2c, 3a-3c; `test_a1_…`, `test_a3_…`, P1S window negatives; `test_spray_anchor_and_threshold_are_per_instance`, `test_single_key_p1_unchanged` | ✓ (A-1..A-3; AI-4, D-6, Q8) |
| §5.4 P4 (i)-(iii) | P4 block, `creators` | rows 14a-14d, 7b (no P4: PI-A explained), 7c (no U on PI-Z) | ✓ |
| §5.4 P2 (download + execute, own connection to the URL host ≤ 60 s, concealment, destination not FULL-covered) | P2 block | rows 9a-9m, 9i (no P2), D5 | ✓ |
| §5.4 P3 (Office parent; encoding/cradle or public connection of the child tree ≤ 5 min) | P3 block | rows 13a, 13b | ✓ |
| §5.5 RF1-RF7, roots and coverage | red-flag block | D5 expected RFs, rows 7a, 8h, 9a, 9i, 13a; `test_c4_…`, `test_c1_…`, X4 `test_rf5_needs_a_user_writable_path` | ✓ |
| §5.5 RF4 / §5.4 P3 "public destination" | `classify_destination`, `is_public`, IANA snapshot | `test_classify_destination_*`, `test_is_public_ipv4_matches_legacy_rule`, `test_iana_snapshot_*`, `test_ipv6_registry_structure`, `test_unknown_destination_materiality`, `test_public_ipv6_destination_raises_rf4` | ✓ (AI-10, F-5) |
| §5.5 an uncovered RF blocks explanation of its root | `explain_local` (ANY of `roots`) | `test_c4_…` (D-AGG-1), `test_multi_root_…`, mutations G26, G57 | ✓ |
| §5.6 I-1 (roots, observables, records, shared command, consequence) | `independent`, `shared_command`, `consequence`, `url_relation`, `_url_in_text`, `_child_command_in` | rows 4c, 7b, 14b, 14d; E9-E11; `test_unanchored_…`; hostname/URL/lineage tests | ✓ (AI-7, D-1; status `unresolved`) |
| §5.6 I-2 same-observable external-local | `independent` | rows 9c, 13b, 15a; E3-E5; `test_i2_pairs_never_unresolved` | ✓ |
| §5.6 I-3 one count per destination | I-3 block | rows 8h, 9c; E6 `test_worked_example_e6_…`; `test_c4_…` | ✓ |
| §5.6 I-4 one external count per BI | TI units | row 8g; E7 | ✓ (AI-8) |
| §5.6 I-5 RFs; M-7 | `independent`, `consequence` | rows 7b, 7c; E1, E2, E10 | ✓ |
| §5.7 step 1 indicator tiers (S, M pattern, SP, U, non-contributing; low TI recorded only) | indicator builders | every row test | ✓ |
| §5.7 step 2 explanation (case 2 of a FULL-covered start, no uncovered RF on the root; TI never by approval; medium TI only by an applicable vendor list; S2 never) | `explain_local`, TI block | rows 1b, 6a, 8b, 8d, 8g, 9i, 14c; mutation G19 | ✓ (AI-6: auth has no route) |
| §5.7 step 3 M (S; M pattern; 2 independent U/SP; U/SP + independent RF) | `establish` (exhaustive), `MPath`, `m.paths` | every row; `test_rfs_and_sps_never_establish_m_alone`; `test_f1_*` (6, incl. rows 9h, 15e, all 66 frozen cases against the pre-pass legacy fields), `test_row_15d_rev4_6_*` (7, revision 4.6) and `test_row_15d_unapproved_variant_keeps_its_six_valid_u_plus_rf_paths` | ✓ (AI-14, F1) |
| §5.7 step 4 V1-V4, V3a / V3b | verdict block | every row; drafts D1-D5; `test_ai9_…`; §5.11 test; X3, X6 | ✓ (AI-9, AI-12, AI-13) |
| §5.2.4(3) V2 = M on case-3 activity, established independently of AU | V2 pass with exclusions, `qualifying_s2`, `v2_rejected_candidate` | `test_c4_…` (D-AGG-1), `test_d2_*` (5), `test_ti_u_on_au_unlisted_…`, `test_medium_ti_on_au_case2_…`, `test_f4_*` (4: exemption only on the AU's flow / content hash, schema boundary, V2 reached only through the exemption, TI-U on a listed destination never exempt) | ✓ (AI-9, D-2, D-7, Q1-Q3, F4) |
| §5.11 failed calls: label-free evidence remains; V3b can still apply (false-benign risk) | verdict block | `test_section_5_11_false_benign_…`, `test_failed_calls_…` | ✓ |
| permutation invariance | sorted outputs | `test_outputs_are_invariant_…` (7 rows × 10 shuffles), `test_multi_root_…` (6 shuffles) | ✓ |

### Decision table, consistency matrix, worked examples
- **All 61 rows of §5.10** have a scenario builder; `test_every_decision_table_row_gives_its_frozen_verdict` parses the FROZEN
  table from the design document and asserts each row's verdict (61 cases). Row-specific AGG facts (M rule and constituents, S1
  basis, P-patterns, TI units, RFs, case-3 linkage, limitations) are asserted in 21 further tests.
- **All 72 matrix rows of §5.12** (`test_every_consistency_matrix_row_gives_its_frozen_verdict`, parsed from the frozen document):
  the verdict, and that each `T:` row's expected triple equals the table's.
- **Intermediate facts, not only verdicts (F-9).** `test_every_decision_table_row_has_its_frozen_path_facts` parses each row's
  frozen **Path** column (49 distinct phrases) and checks every phrase against a checker written from the frozen semantics
  (`PATH_FACTS`, e.g. "S1 access-only" -> M `unexplained_S`, S1 bases {b} only, allow-list NOT verified; "single U (I-4)" -> no M,
  one TI unit with two matches). Six phrases are COMP-1.5 compromise facts and are listed explicitly in `COMP_ONLY`; an unknown
  phrase fails `test_every_frozen_path_phrase_has_a_checker`. `test_every_consistency_matrix_row_has_its_rule_facts` maps all 35
  frozen rule ids (`RULE_FACTS`; "(same …)" statements resolved to the rule's previous statement) to AGG facts; COMP-* and TRI-*
  rows are asserted only through the AGG facts COMP/TRIAGE consume. Neither table is modified.
- **Ownership of mixed phrases (F2, 2026-12-15).** `COMP_PARTS` records the three phrases that mix an AGG fact with a COMP-1.5 fact:
  "SP alone + execution observed" (9f: the activity state), "P1S + follow-on" (3b: the logon-session linkage) and "S1 + validated
  dump + follow-on" (1d: the attribution to the extraction). Their checkers verify only the AGG part; the COMP part is never counted
  as verified (`test_path_phrase_ownership_ledger`: 40 AGG, 3 AGG+COMP, 6 COMP-only phrases). Row 9f's checker now asserts that the
  live SP is a P2, that the AGG result equals row 9a's (verdict, M, indicators, red flags, limitations, unsupported and unevaluable
  counts), and that the execution record exists as an attributed CI-8 descendant of the stager whose `-File` argument is the
  downloaded path. "P1S" / "P4" need an unexplained pattern path in `m.paths`; "SP + corroboration" needs an INDEPENDENT pair path
  with an unexplained SP (row 9h no longer passes on the mere coexistence of P2 and TI-U); "single U + visibility limitation" accepts
  only the kinds the frozen T2 clause names, and rows 4b / 10 must show exactly their frozen kinds (`ROW_LIMITATIONS`; no triage
  classification is made - U-4 stays deferred). COMP-EXEC / COMP-DL / COMP-PREC assert the M path COMP will read in `m.paths`.
- **Drafts v7**: D1-D5 reproduce their gold verdict, indicator kinds and expected red flags (D5: RF1, RF2 on the process record,
  RF4 on the connection, RF5 on the write).
- **§5.6 worked examples E1-E11**: five tests (E6 repaired: the signed vendor agent whose hidden cradle reaches a destination
  outside its applicable vendor list - TI-U and RF6 on one destination count once (RF6 and RF4 suppressed, I-3); M = P2 + TI-U
  (I-2), V1; control without the TI: P2 and RF6 share the observable, no M, V4).
- Compromise and triage columns are NOT asserted (COMP-1.5 / TRIAGE-2.4 not implemented); EDR-dependent rows (1d, 1f, 9e) and the
  signature-dependent row (8d, using the test-only `AdmissibleSignature` placeholder) are specification checks only (B-2, B-3).

### Inherited obligations
| Obligation | Implementation | Test |
|---|---|---|
| A-1 windows of the records, never the whole auth BI | `_windows` (AI-5) | `test_a1_a2_two_bursts_…`, `test_a1_failures_outside_the_window_…` |
| A-2 per-instance pattern roots `PAT:<kind>:<digest>` | `auth_ind` | `test_a1_a2_…`, draft D1 |
| A-3 same-key instances never corroborate | shared observable in `independent` | `test_a3_two_same_key_u_instances_…` |
| C-1 no explanation while `rf7_on_root` | `scopes` filter | `test_c1_rf7_on_the_root_…`, `test_c1_a_listed_side_effect_…` |
| C-2 case-3 never explained; V2 decided here | `case3_of`, AI-9 | rows 1c, 7b; `test_c2_…`, `test_ai9_…` |
| C-3 `context_defect` kept | `context_defects`, limitation `context_defect` | `test_c3_…`, row 6c |
| C-4 RF6 from `rf6_observables()`, I-3 | RF6 block, I-3 block | `test_c4_…`, row 8h |
| C-5 NOT_COVERING = visibility limitation | limitation `reference_data_not_covering` | row 8c, D4, `test_c5_c6_…` |
| C-6 V3b needs `inventory_complete` (gap-aware) | V3b block | rows 11a/11b, `test_c5_c6_…` |
| NOT_APPROVED never benign | only FULL scopes explain | `test_not_approved_is_never_benign_authorisation` |

### AGG interpretations and approved decisions (also in the module docstring)
There is **no universal "fails closed" claim** (F-11). Each entry carries a tag: **[FC]** fails closed (the doubtful case can only
remove a benign route or an M); **[APPROVED]** an explicit owner decision or convention; **[LIM]** a documented limitation that is
NOT closed.
- **AI-1 [APPROVED D-5, Q7]** One indicator per support GROUP over its supporting BIs. `roots` (every supporting BI's provenance
  root) is authoritative for explanation, independence and the V2 exclusions; `root` is a deterministic primary/display value only
  (first process-start root, else first sorted root). `group_id`, `group_bi_ids` and `bases` (BI -> label -> basis) are kept.
- **AI-2 [FC D-3, Q6]** Support rules read only PROV-modelled fields and the plain/decoded command. Explicit table of frozen
  alternatives PROV cannot evaluate (`UNEVALUABLE_EVENTS`: 4720; 4728/4732/4756; 1102/104; 5861; and a type-3 logon followed within
  60 s by a 7045/4697 install, whose "same source" the install record does not carry). When the group holds such a record and the
  label is otherwise unsupported, the label is UNEVALUABLE: `LabelDecision.evaluable = False`, `unevaluable_label_count` (never
  counted as unsupported), limitation `unevaluable_support_rule`, benign blocker. No field is invented. 4672 stays "never" support.
  [LIM] unlabelled unmodelled records remain a §5.11 limitation.
- **AI-3 [APPROVED D-4]** credential_dumping (b): no allow-list exists, so "non-allow-listed" is NOT verified -
  `s1_allow_list = "unavailable"`, a non-blocking `reference_data_unavailable` limitation; frozen benchmark verdicts preserved
  (row 1b stays V3a); this is not a claim of proven malice. (c) needs an (a)/(b) basis of the same process.
- **AI-4 [FC D-6, Q8]** P1-spray: each instance is anchored only by an accepted brute_force_authentication proposal whose
  de-duplicated records intersect THAT instance's failures; the §5.3 threshold is evaluated on that instance; an instance-level
  `LabelDecision` (basis `spray_instance`, id `spray:<indicator>`); a label is unsupported only if no BI and no spray instance
  supports it. Single-key P1 unchanged (thresholds and windows unchanged).
- **AI-5 [FC]** greedy, record-ordered 10-min instances that never share a record.
- **AI-6 [FC]** authentication indicators have no explanation route; FULL authentication coverage is reported in
  `authentication_coverage_not_used`.
- **AI-7 [APPROVED D-1, Q4, AMB-4, AMB-5, U-2, U-5]** I-1/I-5 pairs only (I-2/I-4 untouched). "Shared command text" and the AI-7
  literal-artifact consequence as before (M-7 preserved). New URL rule: a flow is an entailed consequence of a command when the
  command's raw or FULLY decoded text (`executed_content`, CI-5) names the EXACT absolute URL (scheme and host case-insensitive;
  path, query, fragment byte-exact; whole token) of a proxy record that belongs to that flow and is a PROV transfer confirmation
  (2xx, bytes > 0, attributed to exactly one anchored process), AND the flow's process is the command's process or a CI-8
  descendant. The same exact URL without verified lineage (CI-8 fails, another host, or a match only in the decodable prefix of a
  partially decodable command) is a third pair status **`unresolved`**: not corroboration (never establishes M in any pass), not a
  consequence; limitation `independence_unresolved` for **every unresolved pair evaluated by the V1 or V2 pass** (both passes
  evaluate every eligible pair, AI-14, so this no longer depends on evaluation order); a benign blocker when M is not established
  (the pair would then have established M in the pass that evaluated it). A pair evaluated only by the diagnostic pass stays
  diagnostic data in `v2_rejected_candidate.pairs` - no limitation, no blocker, never consumed by COMP or TRIAGE (F3, G-2); when no
  candidate forms, it is not retained. Nothing is inferred from PID, GUID, identity, hostname, DNS or time alone. `PairDecision.status` is
  authoritative; `independent` (kept) always equals `status == "independent"` (validated); `evidence` names command, proxy record,
  flow BI and URL. [LIM] literal entailment: an environment-variable output path (`$env:TEMP\tool.exe`) or a benign updater's own
  download written under ProgramData stay independent (V1 pinned by `test_env_variable_path_limitation`,
  `test_benign_updater_limitation`); P2 cannot form for hostname or IPv6 URLs (no DNS; IPv4 TI scope).
- **AI-8 [FC]** two external findings never corroborate; a TI unit is the BI the matches are about.
- **AI-9 [APPROVED D-2, D-7, Q1-Q3, AMB-6]** V1 pass unchanged (M without case-3 items; may use AU-derived evidence, Q2). The V2
  pass excludes (a) AU-derived items - on an AU root or on the AU's case-2 BIs - and (b) items sharing a record with an uncovered
  red flag rooted at an AU (the record that defeated the AU's explanation); TI-U and TI-unverified are not exempt; only an S2 about
  the AU's own destination flow or content is exempt (§5.2.4(3)): `qualifying_s2` (module level since F4) accepts an S2 only on a
  `network_flow` or `file_hash` BI of an AU process (`S2_EXEMPT_BI_KINDS`). The former kind-agnostic case-2 branch was removed: it
  was redundant (CTX's case-2 BIs all belong to the AU process; a TI unit carries only network_flow / file_hash BIs, plus a
  file_write only from an EDR file record that also yields a file_hash of the same process) and broader than AMB-6; `file_write`
  alone never qualifies. If the V2 pass fails only because of the exclusions,
  `m.established = False` and the would-be M is kept in `m.v2_rejected_candidate` (rule, constituents, exclusions, pairs) -
  diagnostic only, never M. Case-3 linkage: S2 through the AU's case-2 and case-3 BIs; TI-U / TI-unverified through case-3 BIs only.
  An RF7-blocked scope is not a FULL-covered action.
- **AI-10 [APPROVED F-5, Q5, AMB-1..AMB-3, U-1, U-3, T-1]** Destination classification `public` / `non_public` / `unknown`
  (`classify_destination`; `is_public` = public only). IPv4 unchanged (outside 0/8, 10/8, 100.64/10, 127/8, 169.254/16,
  172.16/12, 192.168/16, 224/4, 240/4; RFC 5737 = public, AS-3). IPv6 by longest-prefix match over the IANA snapshot below.
  Unparseable values (hostnames, `999.1.1.1`, `010.0.0.1`, bracketed literals) are `unknown`. An unknown destination never creates
  RF4 or P3; it always produces `destination_unclassified`, and a benign blocker only when a public classification would raise an
  uncovered RF4 or form P3.
- **AI-11 [FC]** user-writable = under \Users\, \ProgramData\, \Windows\Temp\, \Temp\, \PerfLogs\, \$Recycle.Bin\.
- **AI-12 [FC]** a context defect "on a record used here" = a change-record coverage with `context_defect` and a result other than
  UNRELATED, or any defective/contested non-change context record.
- **AI-13 [FC]** the activity is every kept non-context record with host and time; V3b needs a complete inventory per host.
- **AI-14 [APPROVED F1]** M paths. The V1 and V2 passes are exhaustive: every unexplained S, every unexplained M-establishing
  pattern and every eligible pair (contributing × contributing, then contributing × counting uncovered RF) is evaluated, also after
  a first path is found; every pair decision is in `m.pairs`. **`m.paths` is the authoritative, complete inventory of the
  M-establishing paths** of the pass that established M, in the frozen rule order. Each `MPath` carries `path_id`, `rule`,
  `evaluation_pass` (V1 / V2 only), `constituents` (indicator / red-flag ids), `constituent_kinds`, `constituent_roots`, `roots`
  (union), `case3_linked_to`, and for a pair the `independence` decision (AGG's `PairDecision`, status `independent`); a validator
  rejects any other shape. **`m.rule` / `m.constituents` are legacy fields equal to `paths[0]`; they are NOT a complete enumeration
  of the M-establishing paths** (rows 9h and 15e: the legacy witness is S1 alone, `m.paths` adds the download-linked I-2 pair).
  Verdict semantics are unchanged: the V2 pass still runs only when the V1 pass finds no path (Q2), so a V1 result lists only
  V1-pass paths (no case-3 item, §5.7 V1) and a V2 result only V2-pass paths (each with a case-3 item). The diagnostic pass never
  yields an `MPath`. Legacy verdict rule, M state, rule and constituents equal the pre-pass implementation on all 61 rows and
  D1-D5 (`LEGACY_M`, computed by the pre-pass `agg.py` in the r5 clean clone).
Feature lists (download, execute, hidden window, dump tooling, task/service/run-key/log-clearing/WMI commands, script/executable
extensions) are deterministic regular expressions in the module (DC), matched on the case-folded plain + decoded text.

### IPv6 registry snapshot (U-1, T-1) - provenance and method
- **Source and retrieval.** One-time, read-only, owner-approved retrieval (U-1) of the official machine-readable XML, one HTTPS GET
  per registry, 2026-12-14 11:31:04Z-11:31:08Z (UTC). No runtime network access and no update mechanism. Snapshot version
  `AEGIS-IPV6-REG-1`. The raw files are kept byte-for-byte in `evaluation/reference/iana_ipv6_20261214/` (T-1 option A):

  | Registry | Official URL | Registry "updated" | Records | Bytes | SHA-256 |
  |---|---|---|---|---|---|
  | IPv6 Address Space | https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xml | 2025-10-23 | 20 | 6956 | `15481d1e549b481f3bd0321c5cd2c0327a00cbd3d5a6fc35fc7b53b51e70b1cb` |
  | IPv6 Global Unicast Address Space | https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xml | 2025-10-10 | 51 | 16013 | `22f9a545e020ea6b9adea9ea0276f3157e32c838682459a45bfe7760de0aefc3` |
  | IPv6 Special-Purpose Address Space | https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xml | 2025-10-09 | 25 | 13447 | `660acf0201b462b8d820605ba1cb20c4ed216acd883ee4a55a17453d73d4c3aa` |

- **Fields used (nothing else).** Address space: `record/prefix`, `record/description`. Unicast assignments: `record/prefix`,
  `record/description`, `record/status`. Special-purpose: `record/address` (first token), `record/destination`, `record/global`
  (footnote references stripped; an empty value reads "not established"). Each registry's `<updated>`.
- **Classification rules.** Special-purpose: `public` iff Globally Reachable = True and Destination = True, otherwise `unknown`
  (False, N/A and empty, U-3). Unicast assignments: `public` iff status ALLOCATED and description is an RIR (AFRINIC, APNIC, ARIN,
  LACNIC, RIPE NCC), otherwise `unknown`. Address-space registry: `unknown` - including `2000::/3` itself, because the registry
  states that space not listed in the assignments is reserved by IANA. Longest prefix wins; equal prefixes: approved overlay >
  special registry > unicast assignments > address space.
- **Explicit approved overrides.** Non-public overlays (Q5, AMB-3): `::/128`, `::1/128`, `64:ff9b:1::/48`, `100::/64`,
  `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `2001:db8::/32`, `3fff::/20` (documentation prefixes are non-public although
  RFC 5737 IPv4 stands in for public - AS-3 covers IPv4 only). `::ffff:0:0/96` and `64:ff9b::/96` classify by the embedded IPv4 -
  for `::ffff:0:0/96` this deliberately overrides the registry's Destination/Globally Reachable False, because dual-stack telemetry
  can log IPv4 connections in mapped form. Teredo (`2001::/32`) and 6to4 (`2002::/16`) are N/A -> `unknown`; their embedded IPv4 is
  NOT extracted.
- **Derived table.** 91 entries (42 public, 10 non_public, 37 unknown, 2 embedded-IPv4), embedded in `agg.py` as
  `IPV6_REGISTRY_ENTRIES` with `IPV6_REGISTRY_SNAPSHOT` metadata; SHA-256 of the canonical JSON entries (`[prefix, class, source]`,
  sorted by network address then prefix length, separators `,` `:`) = `aa86da35cf42cb6ff94aad524f916932b643f5f5f9ef7574c25f6703ec6d94f0`.
  `test_iana_snapshot_rederives_the_classification_table` re-derives it independently from the raw XML (hashes verified before
  parsing); `test_iana_snapshot_raw_files_are_pinned`, `test_iana_snapshot_registry_metadata`, `test_ipv6_registry_structure`
  (address space tiles `::/0`; every public entry justified by its registry fields) and 46 classification cases pin the rest.
- **Meaning.** IANA "Globally Reachable" is a registry attribute (forwardable beyond an administrative domain); the registry itself
  says entries are not guaranteed routability. An RIR allocation does not show that an address is assigned, announced or reachable.
  "public" in AGG means only "eligible for RF4/P3 per the registry". [LIM] allocations made after the snapshot classify `unknown`
  (never public); a refresh needs a new version, digest and owner approval.

### D-AGG-1 - resolved by D-2 (choice C)
An approved **encoded** script (FULL) contacts a public destination outside its declared `approved_destinations`: RF4 sits on AU's
root (AU's own U is no longer explained) and RF6 (root `OBS:<dest>`) carries the SAME network record c:n. Under D-2 the V2 pass may
use neither the AU-derived U nor RF6 (one record cannot both defeat AU's explanation and supply V2 evidence) -> no M -> **V4**
(frozen precedence). The would-be M (U + RF6) is reported in `m.v2_rejected_candidate` only. The plain `command_exact` control (F-12:
its connection now carries the inventory.exe image of its process start) gives only RF6 -> V4 (`test_c4_…`).

### Mutation testing (in-memory: each mutated source exec'd as the module in a child process; `agg.py` never written)
**2026-12-15 (design revision 4.6, row-15d tests replaced): the same 97 re-run against the updated tests - 95 caught, 0 not caught,
0 invalid, 2 equivalent (G46, X7); `agg.py` byte-identical after the run. Two further mutations aimed at the row-15d facts, both
caught: R1 covered red flags counted for M (pair eligibility ignores coverage) - by the strengthened COMP-DL / 15d fact checker
(and `test_d2_au_case2_exclusion_is_necessary`); R2 RF1 covered without the exact approved command - by
`test_row_15d_rev4_6_without_the_content_link_the_red_flags_are_uncovered` (and the row-9 SP tests).**

**2026-12-15 (acceptance-review pass): 97 mutations - 95 caught, 0 not caught, 0 invalid, 2 equivalent (G46, X7).** The 82 below
were re-run against the new code (G44 and G51 re-targeted: the limitation now reads V1/V2 pairs only, the diagnostic branch
changed) plus 15 new ones, all caught: H1 pair paths only while no path exists; H2 pair decisions not recorded after a first
path; H3 only the first S a path (initially NOT caught - fixed by the completeness assertions of
`test_f1_legacy_m_fields_unchanged_and_paths_consistent_on_every_frozen_case`: rows 1d / 1f have two S1 paths); H4 only the first
M-pattern; H5 diagnostic paths in `m.paths`; H6 V2-pass paths labelled V1; H7 path roots from the primary root only (G-1); H8 path
case-3 linkage dropped; H9 legacy constituents from the last path; H10 MPath accepting a non-independent decision; H11 candidate
pairs feeding the limitation; H12 diagnostic pairs merged into `m.pairs`; H13 S2 exemption on any AU BI kind (the old broad case-2
route); H14 S2 exemption without the AU-process condition; H15 `file_write` alone qualifying.

2026-12-14: 82 mutations: **80 caught, 0 not caught, 0 invalid, 2 equivalent**. Equivalent: **G46** (the AU-root branch of the V2
exclusion removed): CTX places every AU-entailed BI in case 2, so an AU-rooted item is always excluded by the case-2 branch (G47,
caught); the AU-root branch is kept as defence in depth. **X7** (vendor-list mitigation for non-ipv4 matches): `vendor_list_mitigates`
already requires the TI's matched record to be the list's network record, which a SHA-256 match never is. G17 (same-root check
removed), equivalent before the correction pass, is now caught (`test_multi_root_indicator_uses_all_roots`). New mutations G37-G72
cover F-1, D-1 (URL consequence, whole-token matching, lineage, full decoding, unresolved status, limitation, blocker), D-2
(exclusions, Q3 exemption scope, Q1 candidate never M), D-3, D-4, D-5/Q7 (group BIs, primary-root-only explanation and
independence), D-6, D-7, F-5 (IPv6 never public, unknown treated as public, no limitation, no materiality blocker, shortest match,
2000::/3 public, Teredo public, 3fff::/20 overlay removed, table digest and raw-file hash altered, embedded IPv4 ignored); X1-X12 are
the audit mutations (X9 dropped: it is now the implemented F-1). The 35 original mutations G1-G36 (9 re-targeted to the corrected
code: G2, G10, G17, G19, G22, G23, G26, G31, G34) are listed below.

Original 35 (2026-12-05: 34 caught, 1 equivalent):
G1 A-1 whole-BI P1; G2 A-2 shared pattern root; G3 A-3 shared observable ignored; G4 C-1 RF7 scope explains; G5 C-2 case-3
explained; G6 C-3 defects discarded; G7 C-4 RF6 dropped; G8 C-5 limitation dropped; G9 C-6 V3b without inventory; G10 I-2a
unverified TI corroborates (both guards removed - each guard alone is redundant with the other); G12 I-3 off; G13 I-4 per record;
G14 shared command ignored; G15 consequence ignored; G16 M-7 broken (any named path a consequence); G18 UNANCHORED corroborates;
G19 TI explained by approval; G20 P2 on a covered destination; G21 SP establishes M alone; G22 P4 with explained PI-A; G23 P4 with a
persistence-only PI-A; G24 V1/V2 reversed; G25 gaps ignored; G26 uncovered RF no longer blocks explanation; G27 RF1/RF2 covered
without an exact command; G28 RFC 5737 private; G29 > 3 labels accepted; G30 failed call keeps labels; G31 S1 without
PROCESS_VM_READ; G32 S1 (c) without a validated dump of the S1 process; G33 obfuscation without encoding; G34 spray without anchor;
G35 P1S outside 30 min; G36 V3a with no explanation. **Equivalent: G17** (same-root check removed): under PROV's root assignment two
local items with one root always also share an observable or a command record, so the explicit check (required by I-1) is
redundant. Initially not caught and fixed by new tests: G4, G34, G35.

### What COMP-1.5 and TRIAGE-2.4 will consume (not implemented; AGG stops here)
`verdict` / `verdict_rule`; `m`: **`paths` (authoritative complete path inventory, AI-14)**, case-3 linkage, pairs with `status`,
and the legacy `rule` / `constituents` (= `paths[0]`, not complete); indicators with kind, tier, **`roots`**
(and the display `root`), observables, records, `s1_bases`, `s1_allow_list`, `known_malicious_content`, `edr_dependent`,
`explained`, `case3_linked_to`, `group_id`, `bases`; red flags with root, `covered`, `counts_for_m` (`uncovered_rf_roots()` is the
D-16 counting unit); `visibility_limitations` (gap, not fully decodable command, NOT_COVERING reference data, context defect,
unevaluable support rule, reference data unavailable, destination unclassified, independence unresolved);
`unevaluable_label_count`; `ipv6_registry_version`; PROV's activity-state facts (`transfer_confirmations`, proxy attribution,
`validated_lsass_dump`) and CTX's TI tiers. Not provided by AGG: activity states, download linkage, logon-session follow-ons (P1S
confirmed, 3b) and "execution observed" - COMP's.

**Boundary obligations for COMP-1.5 / TRIAGE-2.4 (recorded now, applied when those policies are authorised):**
- **G-1** COMP's download linkage "(a) an indicator on PI-D's root" (§5.8) means `PI-D ∈ indicator.roots`, never only `root`.
- **G-2** `m.v2_rejected_candidate` is diagnostic only: never M, never consumed by COMP or TRIAGE.
- **G-3** COMP and TRIAGE must accept the four new limitation kinds (`unevaluable_support_rule`, `reference_data_unavailable`,
  `destination_unclassified`, `independence_unresolved`).
- **G-4** `s1_allow_list = "unavailable"` must never be reported as a verified allow-list check.
- **G-5** a pair with `status = "unresolved"` is neither corroboration nor a proven consequence.
- **G-6** (U-4, deferred) whether the four new limitation kinds count under T2's visibility-limitation clause (the frozen list names
  telemetry gap; truncated or not fully decodable command; reference data not current; context defect) is a TRIAGE-2.4 decision.
- **G-7** "public" is a registry attribute, not proof of reachability; reports carry `ipv6_registry_version`.
- **G-8** (F1) COMP-1.5 computes a compromise level per path from `m.paths` and takes the highest (§5.8 precedence). It never
  treats `m.constituents` as the complete set of M constituents and never re-evaluates independence: a pair path's `independence`
  is AGG's authoritative decision. A constituent's facts (observables, `s1_bases`, records, `known_malicious_content`) are read
  from `AggResult.indicator(id)` / `red_flags` by id.

### Limitations and open points (nothing concealed)
- Blockers unchanged: B-1 (Sysmon field names: GrantedAccess, TargetObject, Hashes, FileVersion…), B-2 (EDR: rows 1d, 1f, 9e are
  specification checks; `edr_dependent` set), B-3 (no signature source: 8d only with the test placeholder), B-4 (4104 not read).
- [LIM] D-1 residual classes (literal entailment): environment-variable output paths and a benign updater's own download stay
  independent -> V1 (pinned). No DNS: P2 cannot form for hostname URLs; IPv6 URLs are not P2 hosts (IPv4 TI scope).
- [LIM] CTX compares listed destinations as IPv4 only (`_canon_ipv4`, CTX-1.5 signed off): an IPv6 destination is never "listed",
  so an approved IPv6 destination cannot explain a flow (fails toward not-benign).
- [LIM] D-3 residual: unmodelled records without a proposed label (and 4104, B-4) remain a §5.11 limitation.
- [LIM] IANA allocations after the 2026-12-14 snapshot classify `unknown`.
- **OC-1 - CLOSED 2026-12-15 by design revision 4.6 (owner-approved R-a).** The revision-4.5 row-15d fixture (a plain,
  unapproved download) gave, besides the U(ux) + U(uy) witness, six valid U + RF paths pairing each U with the uncovered RF1 / RF4
  / RF5 on the download's root (§5.6 I-5), which §5.8(a) ("an uncovered RF on PI-D") would count for download linkage. Decided:
  the literal §5.8(a) rule stays; D1 (covered red flags treated as absent) and D4 (narrowing RF1) rejected; the six paths are
  valid and kept in the non-frozen derived variant `_row_15d_unapproved_variant`
  (`test_row_15d_unapproved_variant_keeps_its_six_valid_u_plus_rf_paths`); only row 15d's premise changed - its download is a
  ConfigMgr Run Scripts process FULL-covered by a content-linked approval, whose RF1 / RF4 / RF5 exist and are covered (not
  pair-eligible), so the frozen row has exactly one path, U + U (`test_row_15d_rev4_6_*`). No AGG code changed and no path is
  filtered. For COMP-1.5 (when authorised) §5.8(a) is unchanged: an uncovered RF on PI-D's root links the download (the
  unapproved variant); a covered one is not "an uncovered RF" (revised row 15d).
- The approved-content hash of row 15d (SHA-256 of the decoded script = the attached export) is a script hash, never a payload
  hash; the row's payload has no content-hash record and no TI (`test_row_15d_rev4_6_script_hash_links_the_approval_and_is_not_a_payload_hash`).
- AGG-2.4 is signed off by the owner (2026-12-16) against the frozen revision 4.6; the limitations above were accepted with it.

## 10. Revision history
- **2026-12-04 - initial implementation.** `prov.py` and `test_prov_policy.py` added as new files; IP-1..IP-8 listed; six
  mutation checks (ambiguous proxy accepted, hash confirming its own transfer, PID-reuse guard removed, Sysmon 29 for scripts,
  merge ignoring parent PID, Sysmon 10 as a read) all caught.
- **2026-12-04 - review closure (IP-1, IP-3, IP-6).**
  - IP-1 code changed: `anchor()` used to choose the latest preceding creation *among those with a matching image*, so a record
    naming `C:\Windows\System32\svchost.exe` (PID 500) linked to an earlier creation of that image after PID 500 had been reused by
    `C:\Users\Public\svchost.exe`. The image now only confirms the unique (host, PID, time) candidate.
  - IP-3 code changed: substring test replaced by whole-name matching; unanchored namers now count as candidates.
  - IP-5 code changed (same defect class): all entailment checks and the content-hash tie used substring tests (`10.0.0.1` was
    "entailed" by `10.0.0.15`; a hash of `inv.ps` matched a command naming `inv.ps1`); one matcher now serves all.
  - IP-6 no code change; AGG obligations A-1..A-3 recorded.
  - IP-9 found (not previously listed).
  - Six further mutations (anchor choosing among matching images, substring matching, unanchored namers ignored, no quote
    consistency, task-folder backslash ignored, image consistency check removed) all caught; twelve in total.
- **2026-12-05 - final closure audit.** IP-1, IP-3, IP-5 provisionally accepted; IP-6 accepted conditionally; IP-9 analysed with
  measured cases A–D and recommendation R-9 (code unchanged pending decision). The `anchor()` docstring, which still described the
  pre-closure "matching image" selection, was corrected (docstring only). This file was restructured: one current rules table,
  history moved here, single current test count, distribution planning moved to `docs/github_distribution_proposal.md`.
- **2026-12-05 - decisions and R-9.** IP-1, IP-3, IP-5 accepted; IP-6 accepted conditionally with A-1..A-3 mandatory; R-9
  approved and implemented (`RecordIdentity.reference`, `CollisionGroup`, `collision_groups`, flag `record_reference_collision`;
  collisions computed before duplicate suppression). 17 R-9 test cases added. Four further mutations (reference identity ignored
  for collisions, record_ref used as a native identity, collisions computed after duplicate suppression, record_ref folded into
  the raw-hash duplicate key) all caught; sixteen in total. Frozen drafts v7: PROV output unchanged.
- **2026-12-05 - PROV-1.4 signed off by the user** (IP-1..IP-9 and R-9 approved). Implementation frozen for the remaining
  policies: changes only for a demonstrated regression. A-1..A-3 stay mandatory for AGG-2.4; blockers B-1..B-4 and gap G-1 stand.
- **2026-12-05 - CTX-1.5 implemented** (`ctx.py`, 120 test cases, 18 mutations caught; drafts v7 context results reproduced:
  D2 FULL, D4 UNRELATED + NOT_COVERING + unverified medium TI, D5 PARTIAL, D3 gap). Interpretations CI-1..CI-12; awaiting review.
- **2026-12-05 - CTX-1.5 adversarial review.** CI-1..CI-12 audited against §5.2; 12 fail-closed corrections F-1..F-12 (RF7 no
  longer suppressed by an action defect; RF6 for destinations outside a declared approved_destinations; malformed listing fields
  defective; contested ConfigMgr approvals excluded; entailment only from the matched text; reversed gaps defective; inventories
  voided by overlapping gaps; unparsable TI sharing defective; shared observable never corroboration-grade; full-path image
  comparison; rf7_on_root / case3_attribution / unverified_inputs exposed). 153 cases; 33 mutations, all compiled and caught.
  Drafts v7 context results unchanged. Awaiting sign-off.
- **2026-12-05 - CTX-1.5 signed off by the user** with four explicit interpretations (F-2 RF6 reading; NOT_APPROVED over
  CONTRADICTED; bare installer names, limitation kept; unlisted paths under a declared approved_paths are case-3 without RF7).
  `ctx.py` frozen for the remaining policies; C-1..C-6 mandatory for AGG-2.4.
- **2026-12-05 - AGG-2.4 implemented** (`agg.py`, 238 test cases: all 61 §5.10 rows and all 72 §5.12 matrix rows parsed from
  the frozen document, drafts D1-D5, E1-E11, A-1..A-3, C-1..C-6; §5.3 support rules as AGG's input stage). 35 mutations: 34
  caught, 1 equivalent (G17), none invalid. Interpretations AI-1..AI-13, derivation D-AGG-1. PROV and CTX unchanged. Awaiting
  review; COMP-1.5, TRIAGE-2.4, DL-2.0 not started.
- **2026-12-10 - AGG-2.4 acceptance review: FAIL** (read-only audit; findings F-1..F-12; D-AGG-1 re-analysed).
- **2026-12-14 - AGG-2.4 consolidated correction pass** (owner-approved D-1..D-7, Q1-Q8, AMB-1..AMB-7, U-1..U-5, T-1). Code:
  F-1 ingress command basis on the process start only; D-1 exact-URL consequence with CI-8 lineage and the third pair status
  `unresolved` (U-2, U-5); D-2 V2-pass exclusions and `v2_rejected_candidate` (Q1-Q3); D-3 unevaluable support rules; D-4 allow-list
  removed, `s1_allow_list`, `reference_data_unavailable`; D-5 one indicator per group with authoritative `roots` (Q7); D-6 per-instance
  P1-spray anchoring and counting (Q8); D-7 TI-U / TI-unverified linked through case 3 only; F-5 three-state destination
  classification from the IANA snapshot (raw XML added under `evaluation/reference/iana_ipv6_20261214/`, 3 new files); F-11
  docstring legend. Tests: 238 -> 545 cases (repaired D5, 9b/9j/9k, C-1 fixture, E6, C-4 (V4) with the F-12 fixture, 8g, 2b,
  counting, permutation rows; added D-1..D-7, F-5 reproduction and classification, X3-X6/X10/X11, Path-phrase and matrix-rule
  fact checkers). Frozen verdicts: all 61 rows, 72 matrix rows and D1-D5 unchanged; facts changed as planned (D5/9a/9b/9j/9k no
  longer carry the write's U - now matching draft 5's frozen [P2]; 1d/1f one S1 per group; 8g's TI-U unlinked; S1 basis-(b) rows
  carry the non-blocking limitation). Mutations: 82, 80 caught, 2 equivalent (G46, X7). PROV, CTX and every frozen artefact
  byte-identical. AGG-2.4 NOT signed off; COMP-1.5, TRIAGE-2.4, DL-2.0 not started.
- **2026-12-15 - AGG-2.4 final acceptance review (read-only): PASS WITH FINDINGS** F1 (pair-based M paths not evaluated next to
  an S / M pattern; rows 9h, 15e), F2 (path-checker ownership and coverage), F3 (diagnostic pairs fed the limitation), F4 (broad
  case-2 branch of the S2 exemption).
- **2026-12-15 - acceptance-review correction pass** (owner-approved: F1 option A, F2, F3, F4). Code: exhaustive V1 / V2 passes
  and `MPath` / `m.paths` (AI-14; legacy `rule` / `constituents` = `paths[0]`); `independence_unresolved` only from V1 / V2 pairs;
  module-level `qualifying_s2` restricted to `network_flow` / `file_hash` BIs of an AU process. Tests: 545 -> 558 cases (`COMP_PARTS`
  ownership ledger, strengthened 9f / P1S / P4 / SP + corroboration / single-U-limitation / COMP-* checkers, F1-F4 tests, the U-5
  control made strict). Frozen verdicts and the legacy M fields unchanged on all 61 rows, 72 matrix rows and D1-D5. Open item OC-1
  (row 15d) recorded for the owner. PROV, CTX and every frozen artefact byte-identical. AGG-2.4 NOT signed off.
- **2026-12-15 - design revision 4.6 (OC-1 resolved by R-a; owner-approved) - created, frozen and validated.** Specification:
  §5.10 row 15d's Combination cell only (a separate ConfigMgr Run Scripts download - CcmExec parent, SYSTEM, script in
  `-EncodedCommand`, conditional on §5.2.5 A1-A3 - FULL-covered by a content-linked approval of the process and action,
  destination and output path; RF1 / RF4 / RF5 exist and are covered; no uncovered, M-establishing constituent on its root; the
  payload has no recorded content hash and no TI match and is transferred and executed; the two U are not attributable to it),
  AS-1's scope (rows 6a, 8g, 9i, 15d; the FULL-script rows 1b, 1c, 7a, 7b, 7c, 12a, 14c rely on A1-A3 only as realised in the
  AGG fixtures; A1-A3 are not the AGG obligations A-1..A-3), the design header note and §13.6. New manual review
  `docs/policy_table_review_rev4_6.md` (revision 4.5's + title, note and row 15d: four red-flag facts, two hashes kept apart,
  the payload's UNRELATED coverage vs its case-3 candidacy, label entailment). Revision 4.5 archived byte-identical
  (`docs/archive/experiment_design_qwen_roles_rev4_5.md`, `839c29da…`); its review, manifest, record and generator unchanged.
  Freeze: `build_freeze_manifest_rev4_6.py` (new; reuses the revision-4.5 generator's hashing read-only; refuses to build unless
  revision 4.5 is preserved and only the declared regions changed) -> `freeze_manifest_rev4_6.json` (`4c7bd62a…`); record
  `freeze_record_rev4_6.json` (`1bd16bcc…`) written after the manifest pre-check passed; `verify_frozen_spec.py` passed afterwards.
  The six policy-section hashes, the taxonomy and the matrix equal revision 4.5's; the decision table (`bb3f1137…`) and the
  document (`d135e90c…`) changed; the protected-tree baseline is carried forward unchanged. Tooling: `verify_frozen_spec.py` and
  `verify_public_clone.py` verify revision 4.6 plus the revision-4.5 history; `build_public_baseline.py` derives the unchanged
  baseline from the revision-4.5 constants (`--check` OK). Tests: AGG 558 -> 565 cases (row-15d fixture replaced; the OC-1 test
  replaced by eight revision-4.6 tests - one independent U + U path, RF facts, script vs payload hash, the payload's
  UNRELATED coverage and case-3 candidacy, label-entailment positive and negative controls, content-link controls, the
  unapproved variant's six U + RF paths; the COMP-DL fact checker now also requires that no path has a root on the download
  process; the spec-binding test reads the revision-4.6 manifest and checks equality with revision 4.5), frozen-spec integrity
  3 -> 8, public clone 14 -> 16. Full suite 1085 passed / 1 skipped. `agg.py`, `prov.py`, `ctx.py` and the PROV / CTX test
  files unchanged. Mutations: the 97 re-run - 95 caught, 2 equivalent (G46, X7); two row-15d mutations (R1, R2) caught.
  AGG-2.4 NOT signed off; COMP-1.5, TRIAGE-2.4, DL-2.0 not started.
- **2026-12-16 - AGG-2.4 signed off by the owner** against the frozen revision 4.6 (`freeze_manifest_rev4_6.json`,
  `4c7bd62a…`); revision 4.5 preserved as history; OC-1 closed through revision 4.6. Validation as recorded on 2026-12-15: full suite 1,085 passed / 1 skipped; 97 in-memory mutations: 95 caught, 2 equivalent (G46, X7); all 61 decision-table rows and all 72 consistency-matrix rows validated; clean-clone r7 verifier exit 0 in all six clones, pytest 1081 passed / 5 skipped in five, c2's documented
  directory-name failure (`test_default_root_is_project_dir_on_e`) unchanged. Documentation/status only: no code, test or frozen
  artefact changed. COMP-1.5, TRIAGE-2.4 and DL-2.0 not started (not authorised by this sign-off).
- **2026-12-16 - COMP-1.5 implemented** (owner-authorised 2026-12-16; frozen revision 4.6 verified before and after,
  `verify_frozen_spec.py` exit 0). New module `aegis/evaluation/evidence_policy/comp.py` (`analyze_compromise(res, ctx, agg)`) and
  tests `tests/unit/test_comp_policy.py` (58 test functions, 308 cases). Activity states of every download, download linkage,
  a compromise level per `m.paths` path and the highest level (§11). All 61 decision-table rows' compromise, all 72 matrix rows'
  (verdict, compromise) and the five drafts' gold compromise reproduced; draft 5's frozen activity states reproduced. Rows 3b and
  1d use COMP fixtures carrying the evidence their text names (the AGG fixtures stay probable, asserted). Mutations: 58
  in-memory, 56 caught, 2 equivalent (C25, C38), 0 invalid, 0 broken. Full suite 1,393 passed / 1 skipped. `prov.py`, `ctx.py`,
  `agg.py`, `__init__.py`, their tests and every frozen artefact byte-identical. COMP-1.5 NOT signed off; TRIAGE-2.4 and DL-2.0
  not started.
- **2026-12-17 - COMP-1.5 OD-1 / OD-2 correction pass** (owner decisions of 2026-12-17: OD-1 and OD-2 amended, OD-3..OD-7
  accepted; frozen revision 4.6 verified before and after). `comp.py`: a 4624 before a dump is session creation, never liveness
  (`session_live_at` never establishes liveness; S1 with a validated dump stays probable; `session_liveness_unestablished`); a
  4688 SubjectLogonId is the creator's session, the target process's own session is not established from the registered fields
  (`ProcessSession`, `SessionLink`, `CompResult.session_links`; `target_process_session_unestablished`); strict hex logon ids;
  conflicting / duplicate / malformed ids give no identity (`logon_id_unusable`). Tests: 82 functions, 351 cases (347 passed,
  4 strict xfail = FD-1 / FD-2 - the frozen expectations of rows 1d, 3b and matrix T:1d, T:3b are unchanged and not reachable
  from the authorised evidence). Mutations: 77 in-memory, 76 caught, 1 equivalent (C25), 0 invalid, 0 broken. Full suite
  1,432 passed / 1 skipped / 4 xfailed. `prov.py`, `ctx.py`, `agg.py`, their tests and every frozen artefact byte-identical.
  COMP-1.5 NOT signed off; TRIAGE-2.4 and DL-2.0 not started.
- **2026-12-19 - design revision 4.7 (FD-1 / FD-2 resolved; owner-approved 2026-12-17) - created, frozen and validated.**
  Revision 4.6 archived byte-identical (`docs/archive/experiment_design_qwen_roles_rev4_6.md`, `d135e90c…`). Specification:
  §5.8 (P1S and S1 validated-dump cells; normative *Session evidence*: 1 - session creation is not liveness, no termination or
  liveness evidence is registered, the S1 follow-on route's maximum is probable; 2 - 4688 SubjectLogonId is the creator's
  session, the target process's own session needs unregistered fields, P1S's maximum through that route is probable); §5.10
  rows 1d and 3b Compromise and §5.12 T:1d / T:3b Expected `confirmed` -> `probable` (every other cell unchanged; the two
  matrix Statements kept); header note and §13.7. New review `docs/policy_table_review_rev4_7.md` (rev 4.6's + title, note,
  rows 1d / 3b). No event type or field added; Phase 1 ingestion, drafts v7 and builder v7 unchanged. Freeze:
  `build_freeze_manifest_rev4_7.py` (new; diff audit; refuses to build otherwise) -> `freeze_manifest_rev4_7.json` (`bdb1e8de…`);
  record `freeze_record_rev4_7.json` (`cb359780…`, FROZEN). Hashes: COMP-1.5 `50662245…` -> `1966b767…`; decision table
  `bb3f1137…` -> `8ee65f10…`; matrix `2c38886…` -> `1afe18ff…`; document `d135e90c…` -> `5817dfb7…`; the other five policy
  sections, taxonomy, drafts v7, builder v7 and the protected-tree baseline unchanged. Builder v7 `--audit-doc` (frozen; reads
  the revision-4.5 review) now reports exactly two review-row differences (1d, 3b) and nothing else - required by the 4.7
  builder; the same audit in memory with the revision-4.7 review passes, and with the archived revision 4.6 passes. Tooling:
  `verify_frozen_spec.py` (active 4.7; `--revision 4.6` historical) and `verify_public_clone.py` (active 4.7, history 4.6 / 4.5).
  COMP code (two semantic corrections, no behavioural change): `session_live_at` returns the typed state `unknown` (never
  live, never ended); the null LUID 0x0 has its own status `no_session` (no identity, no link; beside a real id: conflicting);
  `FROZEN_SPEC_SHA256` = revision 4.7's §5.8. Results in §11 (*Revision 4.7*). COMP-1.5 NOT signed off at that time (see the
  next entry); TRIAGE-2.4 and DL-2.0 not started.
- **2026-12-19 (recorded 2026-12-21) - COMP-1.5 signed off by the owner** against the frozen revision 4.7 (manifest
  `freeze_manifest_rev4_7.json`, record `freeze_record_rev4_7.json`). Recorded on the owner's instruction of 2026-12-21, which
  also corrected the stale 'awaiting sign-off' statements in this file, `docs/development_roadmap.md`, `CLAUDE.md` and the
  `evidence_policy` package docstring. `comp.py` and its tests are unchanged (byte-identical). The sign-off does not authorise
  TRIAGE-2.4 or DL-2.0; TRIAGE-2.4 implementation was authorised separately on 2026-12-21.
- **2026-12-21 - TRIAGE-2.4 implemented** (owner-authorised): `triage.py`, `analyze_triage(agg, comp)`, `tests/unit/test_triage_policy.py`;
  results, AMB-1..AMB-8 and the open discrepancy FD-T1 in §12. COMP-1.5's owner sign-off of 2026-12-19 was recorded first (see the previous
  entry). PROV, CTX, AGG, COMP, their tests and every frozen artefact byte-identical (sha256 checked). TRIAGE-2.4 NOT signed off; DL-2.0 not started.
- **2026-12-22 - design revision 4.8 (FD-T1 resolved; owner-approved) - created, frozen and validated.** The owner decided that the CTX
  version-currency signal of row 8c / draft D4 rests on the unverified Sysmon field FileVersion (B-1) and is not verified evidence (AMB-4);
  no CTX -> TRIAGE evidence bridge, no interface or implementation change. Specification: §5.10 row 8c Triage `high` -> `medium` (Combination,
  Verdict, Compromise, Path unchanged) and an explanatory note; §5.12 (TI-U3, D4) and (TI-U3, T:8c) Expected -> `medium`; §10.1 and the draft
  version references v7 -> v8 (D4 gold `medium`); header; §13.8. §5.9 and every other policy section byte-identical (hash `b1adf249…`).
  Revision 4.7 archived byte-identical (`docs/archive/experiment_design_qwen_roles_rev4_7.md`, sha256 `5817dfb7a508db14b465d509e0164a503234503ac9f699306fe4d64b1a408f7f`,
  verified equal to the previous active document before editing). New: `build_drafts_v8.py` + `qwen_roles_drafts_v8.json` (sha256 prefix
  `eef59bb6771eb3ab`; D1, D2, D3, D5, all events, identifiers and the taxonomy equal to v7, asserted by the builder), `policy_table_review_rev4_8.md`,
  `build_freeze_manifest_rev4_8.py` (diff audit 4.7 -> 4.8), `freeze_manifest_rev4_8.json` (`89ede05c…`), `freeze_record_rev4_8.json` (`a2b71c74…`).
  `verify_frozen_spec.py` (active 4.8; `--revision 4.7` and `--revision 4.6`) and `verify_public_clone.py` updated. Tests: TRIAGE xfails removed
  (drafts v8 gold), two COMP revision-comparison tests re-pointed at the archived revision 4.7 (plus one test that 4.8 retains every COMP change),
  integrity (39) and public-clone (22) tests extended. Results in §12. PROV, CTX, AGG, COMP, TRIAGE and drafts v7 / builder v7 byte-identical.
  TRIAGE-2.4 NOT signed off; DL-2.0 not started.

## 11. COMP-1.5 (§5.8) - implemented 2026-12-16; OD-1 / OD-2 corrected 2026-12-17; revision 4.7 2026-12-19; signed off by the owner 2026-12-19
Module `aegis/evaluation/evidence_policy/comp.py`, entry point `analyze_compromise(ProvenanceResult, ContextResult, AggResult) ->
CompResult`; `FROZEN_SPEC_SHA256` = the revision-4.7 manifest's COMP-1.5 hash (`1966b767…`; revisions 4.5 / 4.6: `50662245…`). Data flow:
PROV -> CTX -> AGG -> COMP; the three upstream results are read only (never mutated, never recomputed; asserted for every row).
COMP reuses AGG's detectors and helpers read-only (`RX_DOWNLOAD`, `RX_EXECUTE`, `RX_URL_HOST`, `P2_FLOW_WINDOW`, `INTERPRETERS`,
`_processes`, `_url_in_text`, `_canon_ipv4`, `_is_success`, `item_roots`), PROV's source-record semantics
(`transfer_confirmations`, `content_hash_tie`, `credential_extraction_evidence`, `appears_literally`) and CTX's CI-8
`descendants` / CI-5 `executed_content`, so it never redefines a provenance, context or aggregation fact. No LLM.

Output `CompResult`: `verdict` / `verdict_rule` (AGG's, copied unchanged); `compromise` (none_observed / undetermined / attempted /
probable / confirmed); `compromise_rule`; `deciding_paths`; `paths` (one `PathAssessment` per `m.paths` entry: linked downloads,
routes with level, reason and evidence, path level, EDR dependence); `downloads` (one `DownloadActivity` per download with the
eight states in frozen order, each a `StateFact` with records and reason; destinations, unresolved host names, content paths,
content hashes with their tie, executions, harmful indicators); `limitations` (`CompLimitation`); `session_links`
(`SessionLink`: exact logon-id identity matches, linkage `creator_session` or `target_process_session`, `confirms` true only for
the latter); `edr_dependent`.

### Requirement map (§5.8 -> code -> tests)
| Requirement (§5.8) | Rows / matrix | Upstream inputs | Output | Tests |
|---|---|---|---|---|
| Compromise by verdict: V3 none_observed, V2/V4 undetermined | 1b, 6a, 8d, 9i, 11a, 14c; 1c, 7b; every V4 row; D2-D5 | `AggResult.verdict_rule` | `compromise`, `compromise_rule` | every row; `test_compromise_follows_the_verdict_and_never_upgrades_it` |
| Activity states, each with its own evidence (F-7) | D5; 9a, 9f, 9l, 15d | PROV records, BIs, proxy attribution, `transfer_confirmations`, `content_hash_tie`; AGG detectors | `DownloadActivity.states` | `test_draft5_activity_states_equal_the_frozen_draft`, `test_states_*`, `test_download_attempted_boundaries`, `test_file_creation_never_confirms_transfer`, `test_content_hash_*`, `test_execution_observed_*`, `test_stager_*` (R-5) |
| Download linkage (a) indicator / uncovered RF on PI-D's root, (b) TI on D's destination or tied hash | 9c-9e, 9g, 9h, 9m, 15a-15e; 15d and its unapproved variant | `m.paths` (G-8), indicator `roots` (G-1), red-flag `covered`, TI matched records | `PathAssessment.linked_downloads` | `test_g1_*`, `test_row_15d_*`, `test_ti_on_a_destination_matched_on_another_process_does_not_link`, `test_an_unlinked_download_never_changes_the_level` |
| Path table: P1 / P1-spray attempted; P1S probable / confirmed (session); S1 command-only / access-only attempted; validated dump probable / confirmed (CP-14); S2 not download-linked undetermined; download-linked attempted / probable / confirmed; P4 confirmed; P3 + corroboration probable / confirmed; other combinations undetermined | all V1 rows | `m.paths`, indicators (`s1_bases`, `edr_dependent`, `explained`), 4624 / 4688 Security fields | `PathAssessment.routes`, `level` | `test_s1_*`, `test_od1_*`, `test_od2_*`, `test_authentication_patterns`, `test_p1s_*`, `test_p4_is_confirmed`, `test_s2_*`, `test_download_linked_levels`, `test_p3_*`, `test_other_combinations_give_no_level` |
| Precedence: highest level over all paths; undetermined only when no path gives a level | 15e, 9h, 15c | `m.paths` | `compromise`, `deciding_paths` | `test_15e_precedence_*`, `test_every_path_level_is_justified_by_a_route` |
| Transitions; transfer never beyond attempted; instruction is never observation; requested access is never a read; TI contact alone never an attempt | 9a, 9m, 1a, 8a | as above | route levels | `test_transitions_need_attempt_evidence_cp12`, `test_9a_9f_*`, `test_s1_without_validated_dump_is_attempted` |
| F-3: a follow-on without proof of extraction never lifts S1 | 1h | `s1_bases` | S1 route | `test_f3_*`, `test_s1_on_the_download_process_uses_the_s1_rows_only_cp11` |
| Boundary obligations G-1, G-2, G-3, G-4, G-5, G-8 | - | AGG fields | - | `test_g1_*`, `test_g2_g5_g8_*`, `test_s1_access_basis_reports_the_allow_list_as_not_verified_g4`; G-3: COMP reads no limitation as evidence, every row runs |

### Interpretations CP-1..CP-17 (also in the module docstring)
[FC] fails closed; [OPEN] owner decision needed (implemented default shown); [LIM] documented limitation.
- **CP-1** [FC] D = a process start whose plain/decoded command carries AGG's download indicator; one D per process; root = its
  process-start root. **CP-2** [FC][LIM] destinations = IPv4-literal URL hosts; host names never resolved (limitation).
- **CP-3** [FC] attempted: a PI-D network BI to a destination 0-60 s after PI-D's start, or a PROV-attributed proxy record whose URL
  the command names exactly. **CP-4** [FC] transfer confirmed: `transfer_confirmations(PI-D)` for the named URL only.
- **CP-5** [FC] file created: Sysmon 11 of a path PROV entails from PI-D's command (EDR file records not counted: §5.8 names
  Sysmon 11); these are D's content paths. **CP-6** content hash recorded: PI-D's admissible hash BIs; tie reported separately.
- **CP-7** [FC] execution instructed: an in-memory invoked downloaded string, or a content path named after an execute indicator.
- **CP-8** [FC][LIM] execution observed: a start other than PI-D (R-5), same host, at/after D's Sysmon 11 record of the path,
  whose image is the path or whose script argument (-File / /c / /k argument, first non-option argument, -Command or fully
  decoded -EncodedCommand call target) is the path, with no intervening write by another process. No 4104 (B-4), no EDR
  execution record (B-2); in-memory execution is not observable.
- **CP-9** [FC] harmful execution confirmed: a subsequent unexplained S, M-establishing pattern or corroborated U (a U-tier
  constituent of an independent pair path of `m.paths`) on the executed process or a CI-8 descendant; a path's own constituents
  are never its own harmful follow-on (13b stays probable).
- **CP-10** linkage (a) local roots (G-1) / uncovered RF root, (b) TI observable on D's destination matched on PI-D's flow, or D's
  tied hash. **CP-11** [FC] S1 paths use the S1 rows only (F-3). **CP-12** [FC] no level without attempt evidence.
- **CP-13** [FC][LIM] (OD-2, owner decision 2026-12-17) session fields read: Security 4624 `TargetLogonId` (the session the logon
  CREATED) and Security 4688 `SubjectLogonId` (the CREATOR subject's session) only - the frozen builder's register
  (`REGISTERED_SESSION_FIELDS`, asserted against `build_drafts_v7.py`). The target process's own session needs the 4688 event
  version and Target Subject `TargetLogonId`: not registered (the Phase 1 parser does not extract the System `Version`), never
  read, never established. Identity is exact: a hex LUID `0x` + 1-16 digits (the null LUID 0x0 = status `no_session`, never an
  identity; anything else malformed), same
  host, 4624 TargetLogonId (never its SubjectLogonId); a logon id created by two 4624s on one host, or conflicting / malformed
  4688 ids of one process, give no identity. P1S confirmed needs an indicator on a process whose OWN session is the success's;
  a creator-session match is reported (`session_links`, `confirms` false, `target_process_session_unestablished`) and never
  confirms. Sysmon 1 LogonId not read (B-1); never inferred from user, host, time, process tree or PID.
- **CP-14** [FC][LIM] (OD-1, owner decision 2026-12-17) S1 confirmed: validated dump (basis c) + a post-dump successful
  authentication, from another source, by an account that had a session on the dump host AT DUMP TIME, which is a record of an
  unexplained authentication pattern or has an unexplained contributing indicator on a process whose own session is that
  authentication's (CP-13). A 4624 at or before the dump establishes creation only; a missing logoff proves nothing; a logon-id
  match is identity, not liveness; no termination / liveness evidence is in the input contract (4634 / 4647 not added). So
  `session_live_at` returns the typed state `unknown` (never `live`, never `ended`) and S1 with a validated dump stays probable
  (`session_liveness_unestablished`, naming the state). Revision 4.7 §5.8 *Session evidence* 1 states this rule.
- **CP-15** P3 + corroboration: probable; confirmed with a CP-9 follow-on in the child tree. **CP-16** [FC] other combinations and
  a non-download-linked S2 give no level. **CP-17** [FC] V1 without a path level -> undetermined.

### Owner decisions (2026-12-17; COMP-1.5 itself was signed off by the owner on 2026-12-19)
- **OD-1 (CP-14) - AMENDED by the owner.** Session identity is not session liveness: a preceding 4624 alone does not establish
  that the session was open at dump time, liveness is never inferred from a missing logoff, and no event type is added to the
  input contract. Implemented: `session_live_at` returns the typed state `unknown` (revision 4.7 correction A: previously a
  boolean false, which could be read as 'closed'); S1 with a validated dump
  is probable and reports `session_liveness_unestablished` (dump + the 4624s at or before it). The rest of the CP-14 conjuncts are
  kept and tested with a test stub that supplies liveness (never evidence). Superseded default: "a 4624 at or before the dump is a
  session open at dump time" (`session_end_not_observable`, removed).
- **OD-2 (CP-13) - AMENDED by the owner.** The 4688 creator's session (SubjectLogonId) is distinct from the target process's
  session; only verified, already-authorised fields are used; fail closed when the target session cannot be established.
  Implemented: `ProcessSession` keeps `creator_logon_id` / `creator_status` (established, no_4688_record, no_session, missing,
  malformed, conflicting; `no_session` = revision 4.7 correction B for the null LUID 0x0, previously classified malformed) apart from `target_logon_id` / `target_status` (always not_established: Version and 4688 TargetLogonId are not
  registered); `SessionLink` records each exact match with its linkage; only a `target_process_session` link could confirm P1S.
  Superseded default: "4688 SubjectLogonId = the process's own session".
- **OD-3 - ACCEPTED.** Rows 3b and 1d: AGG's fixtures do not carry the session / post-dump authentication evidence their text names, so COMP
  tests use enriched fixtures (`comp_row_3b`, `comp_row_1d`); with AGG's fixtures COMP gives probable (asserted). AGG's fixtures
  and tests are unchanged.
- **OD-4 (CP-5 / CP-8) - ACCEPTED.** Content paths need a Sysmon 11 record (an EDR file-existence record is admissible under §5.1(4) but §5.8's
  *file created* names Sysmon 11); execution observed is evaluated from process starts by image or script argument only.
- **OD-5 (CP-12) - ACCEPTED.** A download-linked path without download attempted / transfer confirmed gives no level even if execution of D's
  content is observed (transitions read literally).
- **OD-6 (CP-9) - ACCEPTED.** "Corroborated U" = a U-tier constituent of an independent pair path (U + U, U + SP, U + uncovered RF,
  U + TI); corroboration by an S is not evaluated (AGG computes no S pairs); a support group with evidence before the execution is
  not subsequent.
- **OD-7 - ACCEPTED.** The derived unapproved row-15d variant (not a frozen row) gives **probable**: its six U + RF paths are download-linked
  through the uncovered RF1 / RF4 / RF5 on PI-D's root (literal §5.8(a), as decided for OC-1) and the payload's execution is
  observed. The frozen row 15d (revision 4.6) stays undetermined.

### Frozen-table discrepancies FD-1 / FD-2 - RESOLVED by design revision 4.7 (owner-approved 2026-12-17, frozen 2026-12-19)
Under revision 4.6, with OD-1 / OD-2 and the authorised field register, two frozen "confirmed" results could not be
established; their expectations were kept as frozen and marked strict xfail. Revision 4.7 chose the resolution "revise rows
1d / 3b (and T:1d / T:3b)": §5.8 *Session evidence* states the two rules normatively and the four expectations are now
`probable`; the strict xfails and `FROZEN_DISCREPANCIES` are removed, the cases are ordinary passing tests against revision 4.7.
The record of the discrepancies as found under revision 4.6:
- **FD-1 - row 1d and matrix row "S1: validated dump + attributable follow-on: confirmed" (T:1d).** §5.8 requires "an account
  that had a logon session on that host at dump time". No authorised evidence establishes that a session was open at dump time
  (OD-1). COMP gives **probable** (as row 1f), EDR-dependent, with `session_liveness_unestablished`.
- **FD-2 - row 3b and matrix row "P1S with follow-on: confirmed" (T:3b).** §5.8 requires "an indicator on a process of that
  logon session". The only registered 4688 session field (SubjectLogonId) is the creator's session; the target process's own
  session needs unregistered fields (OD-2). COMP gives **probable**, with a `creator_session` link and
  `target_process_session_unestablished`.
- Resolution applied (revision 4.7): rows 1d / 3b and T:1d / T:3b state `probable`; no field or event type was registered. The
  routes become reachable only if a later approved revision registers and verifies the 4688 Version / Target Subject fields and
  session-termination evidence. Rows 1d and 3b remain specification checks (1d is also EDR-dependent, B-2). The matrix
  Statements of T:1d and T:3b still read "...: confirmed" (kept unchanged by the owner's change list; AGG's matrix fact
  checker keys on them): they name the rule's confirmed route, which §5.8 *Session evidence* makes unreachable.

### Tests, mutations, results (2026-12-16)
`tests/unit/test_comp_policy.py`: 58 test functions, 308 cases - every §5.10 row (61), every §5.12 matrix row (72), the five drafts'
gold compromise, draft 5's activity states, positive / negative / boundary / missing-evidence cases for every state and route,
row 15d (revision 4.6) and its unapproved variant, G-1 / G-2 / G-4 / G-5 / G-8, never-upgrade, input immutability and
reproducibility for every row, permutation invariance. COMP-specific record builders use only the registered Security fields
(4624 TargetLogonId, 4688 SubjectLogonId). Results: COMP 308 passed; PROV + CTX + AGG 887 passed (unchanged); full suite 1,393 passed /
1 skipped; builder v7 --check / --selftest / --audit-doc exit 0; `verify_frozen_spec.py` exit 0; COMP outputs of every row, the
variant and the drafts byte-reproducible across processes and hash seeds (digest `5431905c…`).

Mutation testing (in-memory, same method as AGG: each mutated source exec'd as the module in a child process, the COMP tests run
with -x; `comp.py` never written, hash checked): 58 mutations, **56 caught, 2 equivalent, 0 invalid, 0 broken**. Six survivors
of the first run (C16 R-5 exclusion, C30 in-memory instruction, C34 subsequence, C35 explained follow-on, C52 EDR file record,
C53 write entailment) were killed by new behavioural tests. Equivalent: **C25** (TI linkage through an untied hash) - CTX step 1
already makes every sha256 TI on an untied hash low, so such a unit never reaches AGG; **C38** (session host ignored in P1S) - the
candidate processes are already filtered to the success's host.

### Correction pass 2026-12-17 (OD-1 / OD-2): tests, mutations, results
`tests/unit/test_comp_policy.py` now has 82 test functions, **351 cases: 347 passed, 4 xfailed (strict; FD-1 / FD-2)**. Two
tests built on the superseded defaults were replaced (`test_comp_row_1d_confirmed_...` and `test_p1s_confirmed_by_...` ->
`test_od1_*` / `test_od2_*`); no frozen expectation or AGG fixture changed. New behavioural tests: a 4624 before the dump without
liveness (incl. one second before, no logoff anywhere); creation reported when no session precedes the dump; exact 4624
TargetLogonId = 4688 SubjectLogonId reported as a creator-session link that never confirms; a 4688 carrying Version 2 and a
distinct TargetLogonId (unregistered, never read); Version 2 / 1 / 0 / absent with no distinct Target Subject (shared logon not
established); `ProcessSession` keeps creator and target apart; logon-id syntax (15 cases: missing, blank, 0x0, no prefix,
non-hex, >64 bit, integer, two ids, account name); malformed / missing success and creator ids; conflicting 4688 ids of one
process; a logon id created twice on a host; the same id on another host (no collision, no link); 4624 SubjectLogonId never
used; same host + user + one second later without an id; every record COMP names exists in the input (rows 1d / 3b, COMP and AGG
fixtures); OD-3 (only 1d / 3b enriched, AGG builders reused unchanged); OD-6 (a U in no pair path is not corroborated by an S).
Exact-identity logic downstream of the two unestablishable facts is exercised with monkeypatched test stubs (clearly marked as
not evidence): P1S confirms only on the same host, same id, process after the success; the S1 follow-on keeps every CP-14
conjunct (another source, after the dump, same account, session before the dump, an indicator, the target session, same host).
OD-4 / OD-5 / OD-7 remain covered by the existing tests (`test_file_created_needs_a_sysmon_11_record_...`,
`test_execution_observed_needs_the_image_or_the_script_argument`, `test_transitions_need_attempt_evidence_cp12`,
`test_row_15d_*`).

Results: COMP 347 passed / 4 xfailed; PROV + CTX + AGG 887 passed (unchanged); full suite **1,432 passed / 1 skipped / 4 xfailed**
(exit 0); builder v7 --check / --selftest / --audit-doc exit 0; `verify_frozen_spec.py` exit 0; COMP outputs byte-reproducible
across processes and hash seeds 0 / 1 / 123 (digest `393e44b3…`). Mutations (same in-memory method): **77 run - 76 caught,
1 equivalent (C25, unchanged reason), 0 invalid, 0 broken**; `comp.py` byte-identical after the run. The 10 session mutations
of the first run (C38-C47) were retargeted to the corrected code and 19 new ones added (O01-O19: liveness assumed, creator session
confirms, target = creator, unregistered 4688 TargetLogonId read, 4624 SubjectLogonId used, duplicate / cross-host / conflicting /
malformed / null / loosely-formatted / blank ids, limitations and links dropped or mislabelled, S1 follow-on accepting a creator
session or another host). C38 is no longer equivalent (now the host filter itself; caught). C10, O02 and O03 are first hit by a
strict XPASS of a frozen-discrepancy case; re-run with those four cases deselected they are still caught by ordinary tests.

### Revision 4.7 (2026-12-19): tests, mutations, results
`tests/unit/test_comp_policy.py`: **367 cases, all passing, no xfail**. The four former strict xfails (rows 1d, 3b; T:1d, T:3b)
are ordinary assertions against the active revision-4.7 document (parsed by the AGG test module; scenarios and AGG fixtures
unchanged). New: the spec-binding test reads the revision-4.7 manifest (COMP changed, the other five sections equal revision
4.6); `test_rev4_7_*` parse the archived revision 4.6 and the active document - exactly rows 1d / 3b change, only their
Compromise cell, `confirmed` -> `probable`; exactly T:3b / T:1d change, only their Expected cell; COMP returns probable for both
rows (COMP and AGG fixtures) with the verdict and rule unchanged and no confirmed path. Correction A: liveness is `unknown` (3
offsets), reported as `['unknown']`, and neither `unknown` nor `ended` satisfies CP-14 even with a stubbed target session.
Correction B: `no_session` for 0x0 / 0x000... / 0X0 (and "0" malformed), success and creator 0x0 give no identity or link,
0x0 never links even with a stubbed target session, 0x0 beside a real id of one process is `conflicting`. All OD-1..OD-7
tests kept. Old (pre-edit `comp.py`, `27e4ee7e…`, reconstructed in memory) vs new over 69 scenario outputs (61 rows' COMP and
AGG fixtures, the 15d variant, D1-D5): verdict, verdict rule and compromise identical in all; no structural difference; only
the liveness limitation text of rows 1d / 1f changed (it names the state).

Results: COMP 367 passed; PROV + CTX + AGG 887 passed (unchanged); frozen-spec integrity 21 passed (was 8); public clone 18
passed (was 16); full suite **1,467 passed / 1 skipped, 0 xfailed** (exit 0). `verify_frozen_spec.py` (active 4.7) exit 0;
`--revision 4.6` exit 0 (HISTORICAL); `verify_public_clone.py` exit 0 (active 4.7, history 4.6 / 4.5);
`build_freeze_manifest_rev4_7.py --check` and `--diff-audit` OK; builder v7 `--check` / `--selftest` (100 passed) exit 0;
builder v7 `--audit-doc` exit 1 with exactly the two expected review-row differences (§10). COMP outputs byte-reproducible
across processes and hash seeds 0 / 1 / 123 / 4242 (digest `6a433e15…`; it differs from `393e44b3…` only through the
liveness limitation text). Mutations (same in-memory method): **83 run - 82 caught, 1 equivalent (C25, unchanged reason),
0 invalid, 0 broken**; every catch by an ordinary test (no xfail remains); `comp.py` byte-identical after the run. Retargeted:
O01, O08, O09, O10; new: N01 unknown treated as live, N02 unknown represented as ended, N03 0x0 malformed, N04 0x0 beside a real
id not conflicting, N05 no_session reported as missing, N06 spec binding reverted to revision 4.6.

### Limitations and blockers (nothing concealed)
- B-1: Sysmon field names unverified (inherited); Sysmon 1 LogonId is not read. B-2: validated dumps (rows 1d, 1f) and EDR content
  hashes (9e) are EDR-dependent - `edr_dependent` and an `edr_dependent` limitation are set on the result; no EDR execution record
  is read. B-3: not used by COMP. B-4: 4104 not read, so in-memory / script-block execution is never observed
  (`execution_not_observable`). B-5 (not implemented) unchanged.
- [LIM] no DNS: host-name URLs never give destinations (`destination_hostname_unresolved`); a download without a Sysmon 11 content
  path cannot be observed executing (`content_path_unknown`); an execution after another process rewrote the path is not
  attributable (`execution_not_attributable`); session liveness at dump time is never established (OD-1,
  `session_liveness_unestablished`); the target process's own logon session is never established (OD-2,
  `target_process_session_unestablished`); P1S follow-ons without a usable 4688 creator session are reported
  (`logon_session_unattributed`), unusable success logon ids too (`logon_id_unusable`). Consequence, stated normatively by
  revision 4.7 §5.8 *Session evidence*: rows 1d and 3b (T:1d, T:3b) are `probable`; their confirmed routes are unreachable
  from the registered telemetry.
- COMP never consumes `m.v2_rejected_candidate`, unresolved pairs or the legacy `m.rule` / `m.constituents` (tested).

## 12. TRIAGE-2.4 (§5.9) - implemented 2026-12-21; awaiting owner sign-off (NOT signed off)
Module `aegis/evaluation/evidence_policy/triage.py`, entry point `analyze_triage(agg: AggResult, comp: CompResult) -> TriageResult`
(owner decision 2026-12-21: only AGG and COMP are read; PROV and CTX are not parameters). `FROZEN_SPEC_SHA256` = the revision-4.7
manifest hash of §5.9 (`b1adf249…`; the section is byte-identical in revisions 4.5 / 4.6 / 4.7, tested). Deterministic Python, no
LLM, network or file I/O (tested by AST). Upstream results are read only (JSON byte-identical before and after, tested for every row
and draft); verdict, verdict rule and compromise are copied unchanged.

Result `TriageResult`: `level` (critical / high / medium / low), `tier` (T1..T4), `rule` (first holding clause in frozen order),
`matched_clauses` (EVERY clause of the 15 in frozen order with `holds`, evidence ids and the AMB id where one applies), `facts`
(`TriageFacts`: unexplained S / P1S+P4 / SP / U+medium-TI ids, `subsumed_anchors`, known-malicious ids, `uncovered_rf_roots` and the
diagnostic flag count, RF7 ids, M path ids, `attempted_only_p1`, `p2_downloads`, triggering and informational limitations,
`stale_reference_data_verified`), `anomalies`, `verdict`, `verdict_rule`, `compromise`. The level is the first (= highest) holding
tier; the other holding clauses are only recorded.

### Requirement map (§5.9 -> code -> tests)
| Clause (§5.9) | Input | Rule in code | Rows / cases |
|---|---|---|---|
| T1 any unexplained S | AGG indicators | tier `S` and not `explained` | 1a, 1c, 1e-1h, 8a, 8b, 9d, 9e, 12b |
| T1 unexplained P1S or P4 | AGG | kind in {P1S, P4}, not explained | 3a-3c, 14a, D1 |
| T1 compromise probable / confirmed | COMP `compromise` | in {probable, confirmed} | 1d, 1f, 9g, 9h, 13b, 15b, 15c, 15e |
| T1 unexplained P2 with execution observed | AGG P2 + COMP downloads | AMB-5 | 9f |
| T1 known malicious content | AGG `known_malicious_content` | flag (AMB-6) | 9e |
| T1 >= 3 distinct uncovered RF roots | `AggResult.uncovered_rf_roots()` | `len(roots) >= 3` (D-16: roots, never flags) | synthetic (no frozen row has 3) |
| T2 V2 | `verdict_rule` | == V2 | 7b |
| T2 V1 not T1, except attempted-only P1 | `verdict_rule`, `m.paths`, COMP | AMB-1 | 4c, 7c, 9c, 9m, 15a, 15d |
| T2 other unexplained SP | AGG | tier `SP`, not explained | 9a, 9b, 9j-9l, 13a, D5 |
| T2 >= 1 uncovered RF root | as above | `>= 1` | 7a, 8h |
| T2 RF7 | AGG red flags | any RF7 (AMB-6) | none in the frozen rows (synthetic) |
| T2 unexplained U / medium TI with a visibility limitation | AGG indicators + limitations | AMB-2 / 3 / 4 | 4b, 6c, 10, D3 (8c and D4 do not qualify: AMB-4, T3) |
| T3 attempted-only P1 / P1-spray | as T2 V1 | AMB-1 | 2a, 2b |
| T3 other unexplained U or medium TI | kinds U, U-bruteforce, TI-U, TI-unverified | not explained | 2c, 4a, 6b, 8e-8g, 12a, 14b, 14d |
| T4 otherwise | - | no clause holds | 1b, 6a, 6d, 8d, 9i, 11a, 11b, 14c, D2 |

### Owner-approved interpretations AMB-1..AMB-8 (2026-12-21; implemented as approved, not reopened)
- **AMB-1** attempted-only P1 = V1 + COMP `attempted` + >= 1 `m.paths` entry + EVERY path made only of P1 / P1-spray constituents
  (`constituent_kinds`); any other path disqualifies. The exception removes only the "V1" clause; an uncovered RF root, an SP, ... still
  give T2 (tests). The legacy `m.rule` / `m.constituents`, `m.pairs` and `v2_rejected_candidate` are never read (AST test).
- **AMB-2** the visibility route is evaluated on the one `AggResult` (investigation scope); no per-indicator attribution.
- **AMB-3 / G-6** only telemetry gap, `not_fully_decodable_command`, `context_defect` and (verified-stale) reference data trigger it.
  `unevaluable_support_rule`, `reference_data_unavailable`, `destination_unclassified`, `independence_unresolved` and every COMP
  limitation are informational (listed in `facts`, never triggering).
- **AMB-4** a generic `reference_data_not_covering` is NOT stale reference data (CTX raises it for publisher / process / version /
  authenticity mismatches). It counts only when its detail carries `STALE_REFERENCE_MARKER` (`reference_data_not_current_for_observed_version`,
  CTX's own sub-label of a `version_current` mismatch). **AGG-2.4 does not propagate that marker, so with AGG's own output the route is
  inert**; rows 8c / D4 therefore resolve to T3, which revision 4.8 states (FD-T1 resolved, below).
- **AMB-5** P2 <-> download only by exact `process_key in indicator.process_keys`; the P2 must be unexplained and anchored and the download
  `execution_observed` established. Otherwise the P2 is still an unexplained SP (T2).
- **AMB-6** the explicit known-malicious-content and RF7 clauses are kept, listed in `matched_clauses`, and never change a result an
  equivalent clause already fixes (test over all 61 rows and 5 drafts; each also proven independent on a synthetic case).
- **AMB-7** an unexplained pattern-anchor U (`subsumed_by`) is kept (`facts.subsumed_anchors`) and still counts as a U: the result is the
  highest holding tier, so it can raise but never lower its parent pattern's priority. Parent missing or explained while the anchor is
  not -> an anomaly (never silently dropped).
- **AMB-8** anomalies (duplicate indicator ids, COMP/AGG verdict mismatch, compromise inconsistent with the verdict, M verdict without a
  path or a path without an M verdict, V3 with unexplained evidence, V2 without a case-3 link, subsumed-anchor inconsistencies, an
  explained S2 content flag, a covered RF7) are recorded only; level, verdict and compromise are never changed by them.

### FD-T1 - RESOLVED by design revision 4.8 (owner-approved 2026-12-22, frozen 2026-12-22)
Found by this implementation (2026-12-21): approved AMB-4 and the frozen revision-4.7 expectations of row **8c**, matrix **(TI-U3, T:8c)**
and **(TI-U3, D4)** and draft **D4** (all `high`) could not both hold: AggResult carries only the generic `reference_data_not_covering`
limitation, while CTX-1.5 holds `version_current = mismatch` (observed FileVersion 9.4 not in `covers_versions` ['9.3'], list 15 / 19
days old) and the sub-label `reference_data_not_current_for_observed_version`. Evidence (read-only investigation): that signal is computed from the
Sysmon 1 field `FileVersion`, whose name is an unverified assumption (blocker B-1); CTX records it in `unverified_inputs` and describes the
sub-label as descriptive and not decision-changing; `mismatch` also conflates a version, an age and a post-dated-list cause. Owner decision
(2026-12-22): it is therefore not verified evidence under AMB-4; **no evidence bridge from CTX to TRIAGE** was added and the TRIAGE
interface is unchanged. Resolution: design revision 4.8 changes exactly four expectations to `medium` - §5.10 row 8c Triage, matrix
(TI-U3, D4) and (TI-U3, T:8c) Expected, and draft D4's gold (new drafts v8; v7 and builder v7 preserved byte-identical) - and adds the
explanatory note after §5.10 and §13.8. Row 8c's Combination and Path cells, §5.9 (hash `b1adf249…`) and `triage.py` are unchanged; the §5.9
reference-data clause remains and applies once a verified source of reference-data currency exists (it is exercised by a synthetic test).
The four former strict xfails are ordinary passing tests. Revision 4.8 files: `docs/archive/experiment_design_qwen_roles_rev4_7.md`,
`docs/policy_table_review_rev4_8.md`, `evaluation/scenarios/drafts_for_review/{build_drafts_v8.py,qwen_roles_drafts_v8.json}`,
`evaluation/freeze/{build_freeze_manifest_rev4_8.py,freeze_manifest_rev4_8.json,freeze_record_rev4_8.json}`; updated tooling
`verify_frozen_spec.py` and `verify_public_clone.py`.

### Tests, mutations, results (2026-12-21; revision 4.8 update 2026-12-23)
`tests/unit/test_triage_policy.py`: **274 cases, all passing, no xfail** (2026-12-21: 272 cases, 268 passed + 4 strict xfail FD-T1; the four
xfails became ordinary assertions against the revision-4.8 `medium` and two tests were added for drafts v8 / the T3 resolution). Every §5.10
row (61), every §5.12 row (72) and D1-D5 are parsed from / compared with the ACTIVE revision-4.8 document and drafts v8's gold;
every clause with positive, negative and boundary cases (2 vs 3 RF roots, 4 RFs on one root, 10 P2 boundary cases, P1 + another path,
P1 + RF, the four limitations and the four excluded kinds, near-miss marker tokens, scope per call), anomalies, malformed inputs, input
immutability, permutation invariance over every list, AST proof of no I/O and of the AGG / COMP-only interface, byte-identical output across
processes and PYTHONHASHSEED 0 / 1 / 123 / 4242. No row or draft produces an anomaly.
Mutations (in-memory, each mutated source exec'd in a child process, `triage.py` never written and hash-checked): **75 run, 75 caught,
0 survived (0 equivalent), 0 invalid, 0 broken**; caught only by an ordinary failing test (an XPASS(strict) was not counted). They cover
each clause, T1..T4 precedence, the P1 exception (5 variants), the 3-root threshold, root-versus-flag counting, exact P2 key matching, the
`execution_observed` requirement, the four categories, stale-versus-generic reference data, the excluded kinds, subsumed anchors and the
anomaly handling. The 75 mutations were run on 2026-12-21 against the revision-4.7-era tests with an out-of-repository harness; `triage.py`
is byte-identical since, only the gold expectations of the four cases changed, and the harness was **not re-run or recreated** for revision 4.8
(no in-repository mutation harness exists). Full suite after revision 4.8: **1,764 passed / 1 skipped / 0 xfailed** (was 1,735 / 1 / 4:
+4 former xfails, +2 TRIAGE, +18 integrity, +4 public-clone, +1 COMP; the skip is `tests\unit\test_integrity_evtx_config.py:45`, reason
"system evtx not readable"). PROV 169, CTX 153, AGG 565, COMP 368, TRIAGE 274, integrity 39, public-clone 22: passing. Builder v8
`--check` / `--selftest` (101 PASS) / `--audit-doc` exit 0; builder v7 `--check` / `--selftest` exit 0 and `--audit-doc` exit 1 with
exactly four known historical differences (review rows 1d, 3b, 8c and matrix (TI-U3, D4) against v7's gold: the preserved builder reads the
revision-4.5 review and v7's gold); verifiers active 4.8, `--revision 4.7`, `--revision 4.6` and `verify_public_clone.py` exit 0.

### Limitations (nothing concealed)
- FD-T1 is resolved by revision 4.8 (above). - The T1 three-RF-root clause and the RF7 clause are exercised only by synthetic inputs (no frozen row carries them).
- Inherited, not re-derived: B-1..B-5 and every AGG / COMP limitation; COMP limitations are informational. - TRIAGE is not signed off.

## 13. DL-2.0 (§6.1) and the end-to-end pipeline - implemented 2026-12-24

Authority: the owner's final-completion directive of 2026-12-24 (accept TRIAGE-2.4 as the baseline, implement DL-2.0, verify end to end,
release). The directive replaced a separate review cycle; **no owner review of DL-2.0 has taken place**. Nothing upstream was changed.

**What it is.** `dl.py` implements the frozen "DL-2.0 (unchanged)" text of §6.1 (spec hash `c4dce256...`, identical in the manifests of revisions
4.5-4.8). It turns telemetry groups into `GroupProposal`s - the same type a model call yields - so condition D0 shares PROV, CTX, AGG,
COMP and TRIAGE byte for byte with C1-C4. It decides nothing: AGG's §5.3 support rules decide whether a proposed label is evidence.
Rows (first three matching rows, priority order): 1 dump tooling / lsass access; 2 legacy `correlate_authentication` brute force;
3 `download_cradle`; 4 `encoded_command`; 5 `persistence_task` or 4698; 6 4720 / 4728 / 4732 / 4756; 7 LOLBIN image; 8 interpreter image with
a command; 9 management-agent parent; 10 valid signature with services / management parent; 11 `unknown_behaviour`. Signals come from the
legacy read-only `command_features` and `correlate_authentication`, as the frozen text says. WMI, lateral movement, run keys, services,
log clearing and Office children have no rule by design.

**Interpretations (DI-1..DI-6, in the module docstring).** DI-1 row 6 has two outcomes and the total is capped at 3 labels (AGG rejects more),
recorded as `truncated`; DI-2 row 10 needs an `AdmissibleSignature`, which no source can supply (B-3), so it never fires in production;
DI-3 only PROV-kept records count, missing uids are listed; DI-4 row 1 also searches decoded command text with AGG's own dump patterns;
DI-5 the legacy brute-force correlator works per (host, source) on the group's own records; DI-6 duplicate group ids are an error.
Default grouping: one group per PROV behaviour instance (§6.1: "one telemetry group (BI) per call").

**Validation.** 60 unit tests; 20 in-memory mutations (one initially survived - the row 1 / row 2 order swap - and got a test; all caught);
D0 through AGG reproduces every verdict of the five frozen drafts, and through the full pipeline their complete gold (verdict, compromise, triage),
with authored groups and with per-BI groups. This is consistency with the frozen drafts, which were written by the same author as the policies
(design §3 residual limitation), NOT independent validation.

**Pipeline.** `pipeline.py` composes the six policies and keeps every stage's full result; `scripts/run_policy_pipeline.py` is the CLI.
Malformed lines are counted in `load_errors`. Inputs: raw logs or JSONL of normalised events. Observed limitation: the legacy synthetic
datasets lack `SubStatus` and similar fields, so frozen support rules rightly refuse some labels (e.g. `bruteforce_then_success` ->
`insufficient_evidence`); this is correct policy behaviour on thin data, not a defect.
