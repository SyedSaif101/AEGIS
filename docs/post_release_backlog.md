# AEGIS post-release backlog (prioritised; none of it blocks release 0.1)

Each item is grounded in a limitation documented elsewhere in the repository. Order = suggested priority.

## P1 - needed before any empirical claim
1. **Held-out evaluation set and experiments E1-E3** (design §3-§4, §14): family-level split, blind adjudication, headroom H published
   before inference, then C0-C4 vs D0. No such run exists; the qwen3:4b exploratory runs are not a substitute.
2. **Resolve blockers B-1 / B-4** (Sysmon and PowerShell 4104 field names are unverified) against real telemetry; this also removes the
   FD-T1 cause (unverified `FileVersion`) and would allow a verified CTX -> TRIAGE staleness fact (needs a new frozen revision).
3. **Code-signature source (B-3)** so DL-2.0 row 10 and CTX provenance can ever fire; **EDR documentation (B-2)**.

## P2 - engineering
4. Real `.evtx` ingestion test on live logs and keeping `EventRecordID` in the EVTX reader (needed for PROV identity on real data).
5. Pin dependencies (`pyproject.toml`), add CI, replace machine-specific paths in `scripts/install_deps.ps1`.
6. DL-2.0 coverage rows the frozen text omits (WMI, lateral movement, run keys, services, log clearing, Office children) - only via a
   new frozen revision; they are the recall headroom the experiment measures.
7. Mutation harness for TRIAGE/DL committed to the repository (currently run from a scratch location; results recorded in notes).
8. Performance and memory profile of the policy pipeline on large logs (never measured).

## P3 - capability
9. Wire a model-assisted labeller (conditions C1-C4) into `run_pipeline(proposals=...)` after the benchmark decision; semantic
   retrieval (nomic index incomplete), reranker evaluation, NIST/NVD/KEV ingestion, independent qrels review.
10. Phase 4-7 of the roadmap: Sigma evaluation, LLM reviewer, FastAPI service, dashboard, investigation reports from `PipelineResult`.
11. Integrate the policy pipeline into the LangGraph workflow (currently the two run side by side).
12. Choose and add a LICENSE.
