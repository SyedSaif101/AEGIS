# Public benchmark summaries

Three frozen result files in `evaluation/results/` contain raw model reasoning (`thinking`) and full prompts. They stay on the
author's machine and are **not distributed**. They are declared, by SHA-256, in `evaluation/freeze/public_baseline_rev4_5.json`,
and a public clone reports them as NOT VERIFIED (see `evaluation/freeze/verify_public_clone.py`).

| Local-only source | SHA-256 | Public summary |
|---|---|---|
| `evaluation/results/llm_benchmark_v2_20261127T171958Z.json` | `1a40a3a7c792d6038889d01b0afb6436a00e6c5dc95f134abb63c33d1f3a71d0` | `llm_benchmark_v2_20261127T171958Z.summary.json` |
| `evaluation/results/qwen3_think_probe_20261127.json` | `37d2f9727dedc636a19f25d8e4e31bc317c5eaa9c473237e16ee290bd2fd132c` | `qwen3_think_probe_20261127.summary.json` |
| `evaluation/results/qwen3_think_probe2_20261127.json` | `cd903ea095bc3320d3c41d2e9dfd3161dc1102739f30b777cc832b87d2012bef` | `qwen3_think_probe2_20261127.summary.json` |

Each summary keeps numbers, booleans and identifier strings (model, item ids, categories, done reasons, timestamps) and replaces
every free-text field (reasoning, answers, prompts, system prompts, tool-call arguments) by its length in characters. It records
its source hash and its limitations. `build_public_summaries.py` refuses to summarise a source whose hash differs from the declared
one and refuses to write output that contains a forbidden key, free text or the synthetic canary marker. The output is
deterministic: anyone holding a source file can regenerate its summary byte for byte (`--check`).

What the runs mean is described in `docs/benchmark_results.md` (sections "Root-cause investigation" and "Run 2"). Run 2 is
**incomplete** (7 of 48 trials) and is not a valid benchmark result.
