# Phase 3 architecture & reliability review — 2026-11-27

Scope: `aegis/graph/`, `aegis/agents/`, checkpointing, human review, evidence and citation validation, SQLite
concurrency. Method: code inspection plus targeted tests. The tests are in `tests/integration/test_graph.py` (23) and
`tests/integration/test_graph_reliability.py` (29). Everything ran without an LLM.

## Issues found and fixed (each now has a regression test)
| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | Citation whitelist was process-memory only (one `CitationRegistry` per `AgentDeps`). It caused two bugs. (a) A chunk retrieved in investigation A counted as a valid citation in investigation B. (b) After a fresh-process resume the whitelist was empty, so valid LLM-narrative citations were stripped. | Retrieved refs are now a checkpointed state channel (`retrieved`, additive reducer). Validation rebuilds the registry from state for that investigation only. |
| 2 | High | A malformed human decision was persisted by LangGraph as a pending resume value and replayed on every later resume, so the thread was stuck. | The decision is validated in `resume_investigation` before it enters the graph. `approved` is a `StrictBool`, so `"yes"` or `1` is not approval. |
| 3 | High | The reviewer did no alternative-explanation analysis. `benign_encoded_ps_approved` (an SCCM agent running a decoded `Get-Service`) was reported as `malicious_activity_likely`. | Deterministic benign hypotheses come from the cited events: a management-agent parent, a harmless decoded command, internal admin-port traffic, and low-volume internal logon failures. Contrary indicators (download cradle, hidden window, Office parent, public destination) block the downgrade. Explanations are recorded on the finding. |
| 4 | Medium | Threat intel verified techniques via ranked BM25. T1027 was reported as T1027.013. | It now uses an exact document lookup (`KnowledgeStore.document_chunks("attack:<ID>")`). |
| 5 | Medium | Reusing an investigation id silently merged old and new findings, because the reducers are additive. | `start_investigation` refuses an existing thread. `resume_investigation` refuses unknown ids, completed runs, a decision when not awaiting review, and no decision when one is required. |
| 6 | Medium | The dataset could change between pause and resume unnoticed. | An evidence fingerprint (SHA-256 of the normalized events) is stored at pass 1. The reporter re-checks it; on a mismatch the verdict is `inconclusive` with an `EVIDENCE CHANGED` limitation. |
| 7 | Medium | The analysis cache was keyed by dataset only, so it went stale in a long-lived process and grew without bound. | It is keyed by `(investigation_id, dataset)` and released when the report is built. |
| 8 | Medium | The aggregator read the knowledge store outside the shared lock, unsafe once investigations run concurrently. | All store and retriever access goes through `deps.lock`. Concurrency test: 10 investigations on 4 threads sharing one `AgentDeps`. |
| 9 | Low | Detection queried "<ID> detection rule", which returned loosely related Sigma rules. | It queries with the observed behaviour plus the technique filter. In a real-KB smoke run this returned e.g. "Base64 Encoded PowerShell Command Detected" and "Suspicious PowerShell Download and Exe…". The relevance ranking is still not quantitatively evaluated. |
| 10 | Low | `max_iterations` was unvalidated. | It must be an int in [1, 10]. |
| (prior) | High | Parallel specialists failed on thread-bound SQLite handles; the failures were masked by the retry loop. | Fixed in Phase 3 (`check_same_thread=False` plus the lock). The happy-path test now asserts that no specialist errors. |

## Verified behaviour (by test)
- **Parallelism:** a 3-party `threading.Barrier` only releases if all specialists run concurrently, and the test passes.
- **Routing and bounded loop:**
  - Only failed specialists re-run.
  - `max_iterations=1` means no retry.
  - A persistent failure stops at the limit and the run is reported as `inconclusive`.
  - When every specialist fails, a report is still produced.
- **Checkpointing:**
  - A SQLite checkpoint survives closing the connection and building a new graph and new deps.
  - After a simulated crash in the aggregator, a fresh process resumes at `aggregator` without re-running specialists.
  - Threads are isolated by id.
- **Human-in-the-loop:**
  - The run pauses and resumes; the human can reject findings or reject the report.
  - Malformed, non-boolean or unknown-id decisions leave the thread waiting.
  - A valid decision after a malformed one still works.
- **Evidence validation:**
  - Unknown event ids are removed; a finding with no valid events is rejected.
  - A citation that does not exist, or was not retrieved in this investigation, is disputed and removed.
  - Duplicates are merged.
  - An unsupported critical claim is challenged and downgraded.
- **Synthetic scenarios:** no benign scenario is called malicious and no malicious one is cleared (10 scenarios).

## Outstanding limitations (honest)
- **The reviewer heuristics were written with the synthetic scenarios in view.** The 10-scenario check is a regression test, not an accuracy measurement. The heuristics can be wrong both ways; for example, an attacker could run code through a compromised SCCM server.
- **Confidence is a hand-set heuristic, not calibrated.**
- **No LLM has been run through the graph.** The `Reasoner` paths are tested only with fakes.
- **Sigma rules are never executed against the logs** (no pySigma backend yet).
- **The detection agent's rule relevance is unevaluated.**
- **Reporting is coarse.** Technique-context findings are emitted once per supporting correlation, so the same technique can appear several times.
- **Concurrency is serialised.** Retrieval is serialised by one process-wide lock (correct but not scalable), and multi-process use of one SQLite checkpoint file is untested.
- **Retrieval in the real-KB smoke runs is sparse BM25 plus exact lookup.** The hashing "dense" retriever is a lexical baseline; semantic RAG is not claimed until the nomic index is built and benchmarked.

## LLM benchmark (prepared, NOT executed)
- **Files:** `aegis/evaluation/llm_benchmark.py`, `scripts/benchmark_llm.py`, `evaluation/llm_benchmark_config.json`.
- **What it measures:**
  - Structured-output reliability, with prompt-only and JSON-schema `format` modes, including an injection-resistance item.
  - Tool selection, using native Ollama tools with a JSON fallback.
  - Reasoning, as answer-keyed multiple choice plus citation grounding with a fabricated-citation count.
  - Latency: cold load, warm wall time, tokens/s.
  - VRAM: nvidia-smi peak plus the `/api/ps` GPU fraction.
  - RAM: Ollama RSS and minimum free system RAM.
- **Safety:**
  - The default is a dry run.
  - `/api/pull|push|create|delete|copy` are blocked in the client.
  - Missing models are skipped.
  - A free-RAM guard applies (3 GB by default; the dry run just now showed 2.0 GB free, so an execute run would skip every model).
  - Each model is unloaded after use.
- **Tests:** 16 unit tests run against a fake HTTP layer.
- **Dry run against the live server:** none of the 6 candidates is installed on the E: model store; only `nomic-embed-text` is present.
- **The task set is tiny (16 items per model): results will be directional only.**

## Next recommended milestone
1. **Free RAM (≥3 GB), then pull ONE candidate with explicit approval.** `qwen3:4b` or `llama3.2:3b` (about 2–2.6 GB each, Q4) are the cheapest first picks. Then run `python scripts/benchmark_llm.py --execute --models <name>`.
2. Wire the best model in as a `Reasoner`, then run the graph end-to-end on the synthetic scenarios and record the results.
3. Then Phase 4: pySigma rule evaluation on a controlled subset, an LLM-assisted reviewer (keeping the deterministic checks as a floor), and report export.
4. In parallel, when memory allows: finish the nomic index and compare it against the hashing baseline.
