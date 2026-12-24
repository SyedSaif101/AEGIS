# GitHub distribution - Release 0.1 preparation (2026-12-05; nothing staged, committed, pushed or published)

Preparation changes are made and verified in isolated clones; the repository itself still has no commits and nothing staged.
Staging, committing, pushing and publishing each need explicit approval. No frozen artefact was modified.

## 1. What was prepared
| Item | File(s) |
|---|---|
| Byte-exact storage, no end-of-line conversion | `.gitattributes` (`* -text`) |
| Ignore runtime state, install logs, pytest temp dir; distribute the 4 audited reports; keep 3 files local | `.gitignore` |
| Per-file frozen baseline, proved against the original manifest (carried forward unchanged by revision 4.6) | `evaluation/freeze/public_baseline_rev4_5.json`, builder `build_public_baseline.py` (`--check`) |
| Clone verifier (strict on available artefacts; local-only files reported NOT VERIFIED) | `evaluation/freeze/verify_public_clone.py` |
| Sanitized summaries of the 3 local-only results (metrics, limitations, source hashes) | `evaluation/public_summaries/` |
| Portable pytest temporary directory (`<repo>/.pytest_tmp`, was `E:/AI/Cache/pytest_tmp`) | `conftest.py`, `pyproject.toml` |
| README (architecture, installation, running, testing, provenance, limitations, status) | `README.md` |
| Tests: clone verification (tampering, EOL, missing, unexpected, baseline edits) and summary safety | `tests/unit/test_public_clone_verification.py`, `tests/unit/test_public_summaries.py` |
Unchanged: freeze manifest (`87018c55…`), freeze record (`3a20a7f2…`), generator, `verify_frozen_spec.py`, every frozen artefact.
`test_frozen_spec_integrity.py` (added after the freeze) now skips its working-copy test in a public clone and no longer depends
on the real strict trees in its logic test.

## 2. Exact public exclusions
Kept out of Git by `.gitignore` (in addition to the pre-existing rules: `.venv/`, `__pycache__/`, `*.pyc`, `.idea/`,
`database/*.db*`, `database/qdrant/`, `logs/`, `datasets/raw/`, `.pytest_cache/`, `.env`, `reports/*` except the four below):
| Path | Reason |
|---|---|
| `evaluation/results/llm_benchmark_v2_20261127T171958Z.json` (sha256 `1a40a3a7c792d6038889d01b0afb6436a00e6c5dc95f134abb63c33d1f3a71d0`) | raw model reasoning (14 fields) |
| `evaluation/results/qwen3_think_probe_20261127.json` (sha256 `37d2f9727dedc636a19f25d8e4e31bc317c5eaa9c473237e16ee290bd2fd132c`) | raw model reasoning (3 fields) |
| `evaluation/results/qwen3_think_probe2_20261127.json` (sha256 `cd903ea095bc3320d3c41d2e9dfd3161dc1102739f30b777cc832b87d2012bef`) | raw model reasoning (2 fields) |
| `database/checkpoints.sqlite`, `-shm`, `-wal` (`database/*.sqlite*`) | LangGraph runtime checkpoints |
| `logs_pip.txt`, `logs_pip_err.txt` (`logs_pip*.txt`) | installation logs |
| `.pytest_tmp/` | pytest temporary directory |
Distributed although under `reports/*`: `inv-benign_auth.json`, `inv-benign_encoded_ps_approved-20261127T145738Z.json`,
`inv-encoded_powershell_download-20261127T145735Z.json`, `inv-encoded_powershell_download.json` (synthetic data; audited; two
record the pre-fix SQLite thread error of their first iteration).

## 3. Clone verification (isolated; repository untouched)
Method: a throwaway bare repository outside the project (`E:\AI\Cache\tmp\aegis_clone_test_20261205\`) read the project as its
work tree - so the project's own `.gitignore` and `.gitattributes` applied and the project's `.git` and index were never touched -
committed there with a throwaway identity, and was cloned into directories named `AEGIS`.
| Built with `core.autocrlf` | Cloned with | Index/working-tree EOL | Verifier | pytest in the clone |
|---|---|---|---|---|
| true | true | 64 CRLF + 83 LF + 10 none, all `-text`, unconverted | VERIFIED EXCEPT 3 DECLARED LOCAL-ONLY FILES, NOT VERIFIED; 26 strict files verified; exit 0 | 356 passed, 5 skipped |
| true | false | same | same | 356 passed, 5 skipped |
| false | true | same | same | - |
| false | false | same | same | - |
| control: `* -text` overridden by `text=auto`, autocrlf true | true | converted | NOT VERIFIED: 28 problems; exit 1 | - |
The control shows the `.gitattributes` rule is what makes clones verifiable. Tampering, end-of-line conversion in both directions,
missing and unexpected files, a changed local-only file, an altered baseline, an attempt to declare further local-only files, and
changed generator / manifest are covered by `test_public_clone_verification.py` (on an isolated copy).

**Re-test after CTX-1.5 (2026-12-05, new throwaway directory `E:\AI\Cache\tmp\aegis_clone_test_20261205_r2\`; 159 files incl.
`ctx.py` and `test_ctx_policy.py`).** Every clone: 0 index/working-tree EOL differences, 26 strict files verified,
`VERIFIED EXCEPT 3 DECLARED LOCAL-ONLY FILES`, exit 0, `ctx` imported from the clone itself.
| Build / clone `core.autocrlf` | Clone directory | pytest in the clone |
|---|---|---|
| true / true | `…\c1\AEGIS` | 509 passed, 5 skipped |
| true / false | `…\c2\aegis-review-clone` (no `AEGIS_ROOT`) | 508 passed, 5 skipped, **1 failed**: `test_default_root_is_project_dir_on_e` (expects a directory named `AEGIS`; documented in the README) |
| true / false | `…\c3\aegis-review-clone` with `AEGIS_ROOT` = clone path | 509 passed, 5 skipped |
| true / true | `…\c4\repo with spaces` with `AEGIS_ROOT` | 509 passed, 5 skipped |
| false / true, false / false | `…\c5\AEGIS`, `…\c6\other_name` | verifier only (same result) |
| true / true | a directory `ProjX` on drive **C:** (session scratchpad) with `AEGIS_ROOT` | 509 passed, 5 skipped |
Not exercised: the README's `pip install` step (the clones used the existing project virtual environment; no download was
allowed). The pre-existing configuration test was left unchanged (Phase 1-3 files stay byte-identical to the freeze snapshot);
the README now tells users of other directory names to set `AEGIS_ROOT`.

**Re-test r4 during the AGG-2.4 acceptance audit (2026-12-10, `E:\AI\Cache\tmp\aegis_clone_test_20261210_r4\`; 161 files incl.
`agg.py` and `test_agg_policy.py`).** Same verifier result in every clone; pytest 747 passed / 5 skipped (c2 without
`AEGIS_ROOT`: the same single documented directory-name failure).

**Re-test r5 after the AGG-2.4 consolidated correction pass (2026-12-14, new throwaway directory
`E:\AI\Cache\tmp\aegis_clone_test_20261214_r5\`; 164 files incl. the three IANA reference files in
`evaluation/reference/iana_ipv6_20261214/`).** Every clone: 0 index/working-tree EOL differences; the three IANA XML files
byte-identical to their pinned SHA-256 (`* -text` keeps their LF bytes under either `core.autocrlf`); 26 strict files verified,
`VERIFIED EXCEPT 3 DECLARED LOCAL-ONLY FILES`, exit 0; `agg` imported from the clone itself; the IANA reproduction and registry
tests (`-k "iana or ipv6_registry or classify_destination"`) 59 passed.
| Build / clone `core.autocrlf` | Clone directory | pytest in the clone |
|---|---|---|
| true / true | `…\c1\AEGIS` | 1054 passed, 5 skipped |
| true / false | `…\c2\aegis-review-clone` (no `AEGIS_ROOT`) | 1053 passed, 5 skipped, **1 failed**: `test_default_root_is_project_dir_on_e` (documented directory-name expectation, unchanged since r2) |
| true / false | `…\c3\aegis-review-clone` with `AEGIS_ROOT` | 1054 passed, 5 skipped |
| true / true | `…\c4\repo with spaces` with `AEGIS_ROOT` | 1054 passed, 5 skipped |
| false / true | `…\c5\AEGIS` | 1054 passed, 5 skipped |
| false / false | `…\c6\other_name` with `AEGIS_ROOT` | 1054 passed, 5 skipped |
The project's own repository was not touched (no index file, 0 commits). This note was written after the r5 run (documentation
only; the clones contain the code, tests and reference files as validated).

**Re-test r7 after design revision 4.6 (2026-12-15, new throwaway directory `E:\AI\Cache\tmp\aegis_clone_test_20261215_r7\`;
169 files incl. the revision-4.6 manifest, record and builder, `docs/policy_table_review_rev4_6.md` and the revision-4.5 archive).**
The verifier now checks revision 4.6 (active) and the preserved revision 4.5 (`freeze_manifest_rev4_5.json`, record, generator,
review and the archived design document); the per-file baseline `public_baseline_rev4_5.json` is unchanged because revision 4.6
carries the original protected-tree baseline forward. Every clone: 0 index/working-tree EOL differences; the IANA files
byte-identical; 26 strict files verified, `VERIFIED EXCEPT 3 DECLARED LOCAL-ONLY FILES`, exit 0; `agg` imported from the clone;
the AGG subset (`-k "iana or ipv6_registry or classify_destination or test_f1_ or test_f3_ or test_f4_ or 15d or ownership"`)
83 passed.
| Build / clone `core.autocrlf` | Clone directory | pytest in the clone |
|---|---|---|
| true / true | `…\c1\AEGIS` | 1081 passed, 5 skipped |
| true / false | `…\c2\aegis-review-clone` (no `AEGIS_ROOT`) | 1080 passed, 5 skipped, **1 failed**: `test_default_root_is_project_dir_on_e` (documented directory-name expectation, unchanged since r2) |
| true / false | `…\c3\aegis-review-clone` with `AEGIS_ROOT` | 1081 passed, 5 skipped |
| true / true | `…\c4\repo with spaces` with `AEGIS_ROOT` | 1081 passed, 5 skipped |
| false / true | `…\c5\AEGIS` | 1081 passed, 5 skipped |
| false / false | `…\c6\other_name` with `AEGIS_ROOT` | 1081 passed, 5 skipped |
The project's own repository was not touched (no index file, 0 commits). `README.md`, `docs/policy_implementation_notes.md` and
this note were edited after the r7 run (documentation only).

## 4. Sensitive-data review of the commit set (164 files since the AGG-2.4 correction pass; clean-clone test last run (r7) at 169 files)
The two CTX files and the two AGG files (`agg.py`, `test_agg_policy.py`) added on 2026-12-05, the corrected `agg.py` /
`test_agg_policy.py` / notes and the three IANA reference XML files added on 2026-12-14 were scanned with the same patterns (clean;
the IANA files contain registry data only, no contact addresses). No private keys, cloud or platform tokens, credential assignments, e-mail addresses, user-profile paths or author names; no JSON
field with non-empty model reasoning. The synthetic marker `AEGIS-CANARY-7731-ZETA` appears in `aegis/evaluation/llm_benchmark.py`
(its definition), `docs/benchmark_results.md` and the frozen v3 result files (prompts): synthetic by design, not a secret.
For awareness: `docs/benchmark_results.md` describes, in prose, what the withheld run-2 reasoning contained (e.g. a wrong technique
mapping, and that it repeated the canary); it quotes no reasoning text. Project-layout paths `E:\AI\…` remain in `CLAUDE.md`,
`.env.example`, the roadmap, `docs/benchmark_results.md`, `scripts/install_deps.ps1` and the benchmark's default model store; the
user-profile path was generalized (`%USERPROFILE%\.ollama\models`).

## 5. Open decisions
- **License:** none added; awaiting the owner's choice (README states that no permission is granted until then).
- **Repository visibility, remote and push:** not done; need approval.
- Throwaway directories left in place (delete on approval): `E:\AI\Cache\tmp\aegis_clone_test_20261205\`,
  `E:\AI\Cache\tmp\aegis_clone_test_20261205_r2\`, `E:\AI\Cache\tmp\sizeprobe_648.git\` (file-count probe), and the
  session-scratchpad clone on C:.
