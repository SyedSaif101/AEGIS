# AEGIS Architecture

Layers: A ingestion -> B event processing -> C knowledge (hybrid RAG) -> D LangGraph agents -> E evidence ledger/verification -> F reporting -> G Streamlit/FastAPI -> H evaluation.

Implemented so far (Phase 1): raw record preservation (`raw_events`), normalized events (`events`) linked by `raw_id`, SQLite on E: with indexes for exact lookups (event id, user, host, IPs). Normalization is alias-driven and tolerant of missing fields; unmapped fields are retained in `metadata`.

Planned workflow: Validate -> Supervisor plan -> parallel {Forensics, ThreatIntel, Detection} -> Aggregate -> Adversarial review -> (replan loop, bounded) -> Verify -> Report -> Human review.
Design principles: deterministic code first, LLM second; every claim cites event UIDs or retrieved doc/chunk IDs; labels never reach agents.

## Evidence-policy pipeline (condition D0)
`aegis/evaluation/evidence_policy/pipeline.py` composes, in the frozen order, PROV-1.4 (record / process / behaviour identity) →
CTX-1.5 (context applicability, threat-intel, vendor lists, telemetry gaps) → DL-2.0 (deterministic label proposals per telemetry
group) → AGG-2.4 (support rules, indicators, red flags, M, verdict) → COMP-1.5 (compromise level) → TRIAGE-2.4 (priority). It is
deterministic and offline; each stage's complete result is kept in `PipelineResult` so the final verdict, compromise level and priority
trace back to records, indicators, M paths and triage clauses. Model-proposed labels (conditions C1-C4) enter at the DL-2.0 slot as
`GroupProposal`s via `run_pipeline(events, proposals=...)`; no model is wired in. Run: `python scripts/run_policy_pipeline.py FILE`.
It runs beside, not inside, the Phase 3 LangGraph workflow (see `docs/post_release_backlog.md`).
