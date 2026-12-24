# AEGIS

Evidence-grounded multi-agent cybersecurity investigation platform: deterministic log analysis, a hybrid retrieval layer over
MITRE ATT&CK and Sigma, and a LangGraph workflow of specialist agents whose every claim must cite an event or a retrieved
document. Fully local; no paid APIs.

**Status: research prototype (release 0.1 candidate).** Not production software and not validated on real incident data. See
[Project status](#project-status) and [Limitations](#limitations) before relying on anything here.

## Architecture
```
logs (JSON / JSONL / CSV / EVTX)            ATT&CK STIX + Sigma rules (downloaded separately)
        │                                              │
  aegis/security  parse → normalise → raw-record     aegis/rag  parse → chunk → SQLite FTS5 (BM25)
                  SHA-256 → correlate → timeline                + exact-ID lookup + optional Qdrant
        │                                              │        vector index → RRF fusion → citations
  aegis/database  SQLite (raw_events ↔ events)        │
        └──────────────────────┬───────────────────────┘
                     aegis/graph + aegis/agents (LangGraph)
     supervisor → {forensics, threat_intel, detection} in parallel → aggregator → adversarial reviewer
     → bounded re-run loop → human review interrupt → reporter          (SQLite checkpoints, resumable)
                               │
                 aegis/evaluation  LLM benchmark harness; evidence policies PROV-1.4 → CTX-1.5 → DL-2.0 → AGG-2.4 → COMP-1.5 → TRIAGE-2.4
                                   (composed by evidence_policy/pipeline.py)
```
- **Deterministic first.** All agents run without an LLM; an optional `Reasoner` is whitelisted and citation-validated but is not
  wired to any model. Ground-truth labels live only in `datasets/manifests/`, never in events or prompts.
- **Evidence integrity.** Raw records are stored verbatim with their SHA-256; conflicting re-ingestion never overwrites evidence;
  citations are validated against the checkpointed retrieval state.
- **Evidence policies.** `aegis/evaluation/evidence_policy/prov.py` implements PROV-1.4 (record identity, process identity,
  behaviour provenance) and `ctx.py` CTX-1.5 (context applicability, explanation scope, threat intelligence, vendor lists,
  telemetry gaps) of the frozen research design `docs/experiment_design_qwen_roles.md`; see `docs/policy_implementation_notes.md`.

More: `docs/architecture.md`, `docs/rag_design.md`, `docs/phase3_review.md`, `docs/benchmark_results.md`.

## Installation
Requires Python ≥ 3.11 (developed and tested with 3.13.7 on Windows 11). Any drive and parent directory work. If the clone
directory is not named `AEGIS`, set `AEGIS_ROOT` to the clone's absolute path before running the tests (one configuration test
expects that name otherwise):

```bash
git clone <repository-url> AEGIS
cd AEGIS
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
python -m pip install pydantic numpy pyyaml requests psutil pytest \
    langgraph langgraph-checkpoint-sqlite qdrant-client python-evtx pysigma langchain-ollama
```
Versions used during development: pydantic 2.14.4, numpy 2.5.5, PyYAML 6.0.4, requests 2.34.2, psutil 7.2.2, pytest 9.2.0,
langgraph 1.2.24, langgraph-checkpoint-sqlite 3.1.3, qdrant-client 1.20.0, python-evtx 0.8.1, pySigma 2.1.2,
langchain-ollama 1.2.0. `pyproject.toml` does not pin dependencies yet. `scripts/install_deps.ps1` is the author's Windows
installer and uses machine-specific cache paths.

Storage locations come from `aegis/config.py` (override with environment variables such as `AEGIS_ROOT`, `AEGIS_DB`,
`OLLAMA_MODELS`; see `.env.example`). Check them with `python -m aegis.config`.

## Running
```bash
# synthetic scenarios (inert records, RFC 5737 documentation IPs) with separate ground truth
python -c "from aegis.security.synthetic import write_synthetic as w; w('datasets/synthetic','datasets/manifests')"

# knowledge base (needs the ATT&CK and Sigma downloads under datasets/raw/, see Dataset provenance)
python scripts/ingest_knowledge.py --attack datasets/raw/attack/enterprise-attack.json --sigma datasets/raw/sigma_core --no-vectors
python scripts/build_vector_index.py --embedder hashing          # optional lexical-baseline vector index

# one deterministic investigation (no LLM)
python scripts/run_investigation.py --dataset encoded_powershell_download \
    --ingest datasets/synthetic/encoded_powershell_download.jsonl --auto-approve

# the frozen evidence-policy pipeline (condition D0; no LLM, no network): verdict, compromise level, triage priority and their rules
python scripts/run_policy_pipeline.py datasets/synthetic/multi_stage_attack.jsonl        # add --json for the full traceable summary
# input: raw JSON/JSONL/CSV/EVTX logs, or JSONL of already-normalised events (also used for change records, TI matches, inventories)

# LLM benchmark harness: dry run by default; --execute needs a local Ollama and never pulls models
python scripts/benchmark_llm.py
```
Treat every log and downloaded file as untrusted; run Python on raw downloads with `-I`.

## Testing
```bash
python -m pytest -q
# clone directory not named AEGIS:  PowerShell  $env:AEGIS_ROOT = (Get-Location).Path   bash  export AEGIS_ROOT="$PWD"
```
Temporary test files go to `.pytest_tmp/` in the repository (gitignored). Tests that need real EVTX files, a running Ollama
(`live_llm` marker) or locally built indexes are skipped when those are absent.

Frozen research specification (revision 4.8, approved and frozen 2026-12-22; revisions 4.7, 4.6 and 4.5 preserved and
verified as history):
```bash
python -I evaluation/freeze/verify_public_clone.py                  # any clone: verifies every distributed frozen artefact
python -I evaluation/freeze/verify_frozen_spec.py                   # the author's complete working copy only (active 4.8)
python -I evaluation/freeze/verify_frozen_spec.py --revision 4.7    # the historical revision 4.7, from its archive
python -I evaluation/freeze/verify_frozen_spec.py --revision 4.6    # the historical revision 4.6, from its archive
```
In a public clone the first command ends with `VERIFIED EXCEPT 3 DECLARED LOCAL-ONLY FILE(S), NOT VERIFIED`: three benchmark
result files that contain raw model reasoning are intentionally not distributed. Their SHA-256 values are declared in
`evaluation/freeze/public_baseline_rev4_5.json`, sanitized summaries are in `evaluation/public_summaries/`, and their content is
**not** verified by a clone. The repository stores files byte for byte (`.gitattributes`: `* -text`) because the frozen hashes
cover exact bytes.

## Dataset provenance
| Data | Origin | In this repository |
|---|---|---|
| `datasets/synthetic/*.jsonl` | generated by `aegis/security/synthetic.py`; inert records, RFC 5737 IPs | yes |
| `datasets/manifests/*` | ground truth and source notes for the synthetic scenarios | yes |
| `evaluation/scenarios/drafts_for_review/` | hand-authored development / policy-validation drafts (v0–v7); **not** held-out data | yes |
| `evaluation/qrels/` | retrieval relevance judgements, AI-authored, pending human review | yes |
| `evaluation/results/`, `reports/` | outputs of earlier local runs, frozen with the research design (3 files withheld, see above) | yes |
| MITRE ATT&CK enterprise STIX | MITRE CTI; subject to the MITRE ATT&CK Terms of Use | no - download into `datasets/raw/attack/` |
| Sigma core rules | SigmaHQ; subject to the Sigma Detection Rule License | no - download into `datasets/raw/sigma_core/` |
| SQLite databases, Qdrant index, checkpoints | built locally | no (gitignored) |

## Limitations
- No LLM is integrated into the investigation graph. The qwen3:4b benchmark runs were exploratory: run 2 is incomplete (7 of 48
  trials) and run 3 covers one condition only; the model is not used as a verdict-maker.
- All six evidence policies are implemented: PROV-1.4, CTX-1.5, AGG-2.4 (verdicts) and COMP-1.5 (compromise level), signed off by the
  owner; TRIAGE-2.4 (triage priority) accepted by the owner as the project baseline on 2026-12-24 (no separate review cycle was held);
  DL-2.0 (the deterministic labeller, condition D0) implemented 2026-12-24 and not separately reviewed by the owner. The model conditions
  C0-C4 and experiments E1-E3 have NOT been run and no held-out evaluation set exists, so no claim is made that model labels beat DL-2.0.
- The legacy synthetic datasets under `datasets/synthetic/` lack fields the frozen support rules require (for example `SubStatus` for
  brute force), so the policy pipeline correctly reports `insufficient_evidence` for some of them; the policy-validation drafts in
  `evaluation/scenarios/drafts_for_review/` carry the full fields.
- DL-2.0 has no rule for WMI, lateral movement, run keys, services, log clearing or Office children (by design), and its
  "valid signature" row can never fire because no admissible code-signature source exists (blocker B-3).
- Sysmon and PowerShell 4104 field names used by the policies are unverified assumptions (design blockers B-1, B-4); EDR-dependent
  evidence is excluded (B-2); no code-signature source exists (B-3).
- Real EVTX parsing is untested on live system logs, and the EVTX reader does not keep `EventRecordID`.
- The "dense" retrieval measured so far uses a hashing embedder, a lexical baseline; semantic retrieval is not claimed. Retrieval
  qrels are AI-authored and unreviewed. Confidence scores are heuristic, not calibrated.
- All test data is synthetic. Developed and tested on Windows 11 only; some helper scripts and defaults (`scripts/install_deps.ps1`,
  the benchmark's default model store) assume the author's drive layout.

## Project status
| Area | State |
|---|---|
| Phase 1 foundation (ingestion, normalisation, correlation, timeline) | complete |
| Phase 2 retrieval | code complete; evaluation partial |
| Phase 3 LangGraph workflow | implemented and reviewed, deterministic (no LLM) |
| Research design (revision 4.8) | frozen 2026-12-22 (`evaluation/freeze/`); revisions 4.7 (2026-12-19), 4.6 (2026-12-15) and 4.5 (2026-11-30) preserved |
| Evidence policies | PROV-1.4 and CTX-1.5 implemented (signed off); AGG-2.4 (signed off 2026-12-16); COMP-1.5 (signed off 2026-12-19); TRIAGE-2.4 implemented, accepted by the owner as baseline 2026-12-24; DL-2.0 implemented 2026-12-24 (`dl.py`), composed end to end by `pipeline.py` |
| Policy pipeline (D0) | `scripts/run_policy_pipeline.py FILE`: PROV → CTX → DL → AGG → COMP → TRIAGE, deterministic, offline; reproduces the full gold (verdict, compromise, triage) of all 5 frozen drafts |
| Phase 4 onward (Sigma evaluation, LLM reviewer, API, dashboard, evaluation) | not started |

Roadmap: `docs/development_roadmap.md`.

## License
No license has been chosen yet. Until one is added, no permission to use, copy, modify or distribute this code is granted.
