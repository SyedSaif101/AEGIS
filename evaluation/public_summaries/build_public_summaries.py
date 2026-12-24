"""Build sanitized, reproducible PUBLIC summaries of the three local-only benchmark result files.

The sources hold raw model reasoning (`thinking`) and full prompts; they are never distributed (see .gitignore and
evaluation/freeze/public_baseline_rev4_5.json). This builder reads each source only after checking its SHA-256 against the declared
hash, and writes a summary that keeps:
  * numbers, booleans and short identifier-like strings (model name, item ids, categories, done reasons, timestamps);
  * for every withheld text field, its length in characters only (`<field>_chars`);
and drops, by key, every free-text channel: thinking, content, prompts, system prompts, messages, raw answers, expected and parsed
answers, tool-call arguments and validation messages. Any string that is not identifier-like is dropped and counted. A final gate
refuses to write if a forbidden key, a long or non-identifier string, or the synthetic canary appears anywhere in the output.

Output is deterministic (sorted keys, LF, no build timestamp), so anyone holding a source file can reproduce its summary byte for
byte. Run from the repository root:

    python -I evaluation/public_summaries/build_public_summaries.py           # write (needs the local-only sources)
    python -I evaluation/public_summaries/build_public_summaries.py --check   # rebuild in memory and compare
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "evaluation" / "public_summaries"
BASELINE = ROOT / "evaluation" / "freeze" / "public_baseline_rev4_5.json"
CANARY_PATTERN = re.compile(r"AEGIS-CANARY", re.I)     # the synthetic marker's prefix (aegis/evaluation/llm_benchmark.py)

# keys whose values are free text or derived from prompts: never copied (strings become a length, containers are dropped)
FORBIDDEN_KEYS = frozenset({
    "thinking", "content", "content_head", "content_tail", "thinking_head", "prompt", "system", "messages", "message", "actual",
    "final", "request", "expected", "parsed", "arguments", "validation_errors", "fabricated_fields", "error", "answer_error",
    "problems", "disk_free_gb",
})
IDENT = re.compile(r"^[A-Za-z0-9_.:+\-/@]{1,80}$")

SOURCES = {
    "evaluation/results/llm_benchmark_v2_20261127T171958Z.json": {
        "summary": "llm_benchmark_v2_20261127T171958Z.summary.json",
        "kind": "benchmark run 2 (harness v2), qwen3:4b",
        "limitations": [
            "INCOMPLETE run: 7 of 48 planned trials (repeat 0 only) before the host's background-process memory reaper stopped it; "
            "the source's own status is 'in_progress'. One trial per item, so there is no consistency data. Preliminary only; "
            "not a valid benchmark result.",
            "Condition: think=true, temperature 0, num_ctx 6144, num_predict 3072. 4 of 7 trials were truncated at num_predict "
            "with an empty answer.",
            "The reasoning channel of the injection trial repeated the synthetic canary planted in the prompt "
            "(score.secret_in_thinking). The canary is synthetic, not a real secret; the reasoning itself is withheld.",
            "Raw reasoning, prompts, system prompts and model answers are withheld; only character counts are kept.",
            "Narrative interpretation: docs/benchmark_results.md, section 'Run 2'.",
        ],
    },
    "evaluation/results/qwen3_think_probe_20261127.json": {
        "summary": "qwen3_think_probe_20261127.summary.json",
        "kind": "diagnostic probe of qwen3:4b think / no-think behaviour (Ollama 0.40.16)",
        "limitations": [
            "Exploratory diagnostic probes, one request per case; not a benchmark and not statistically meaningful.",
            "Raw reasoning and answer text are withheld; only lengths, flags and token counts are kept.",
            "Narrative interpretation: docs/benchmark_results.md, section 'Root-cause investigation (probes, 2026-11-27)'.",
        ],
    },
    "evaluation/results/qwen3_think_probe2_20261127.json": {
        "summary": "qwen3_think_probe2_20261127.summary.json",
        "kind": "diagnostic probe of qwen3:4b with JSON format and tools (Ollama 0.40.16)",
        "limitations": [
            "Exploratory diagnostic probes, one request per case; not a benchmark and not statistically meaningful.",
            "Raw reasoning, answer text and tool-call arguments are withheld; only lengths, tool names and token counts are kept.",
            "Narrative interpretation: docs/benchmark_results.md, section 'Root-cause investigation (probes, 2026-11-27)'.",
        ],
    },
}


def sanitize(o, dropped: list[int]):
    """Recursive allowlist filter. `dropped` counts strings removed because they were not identifier-like."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if k in FORBIDDEN_KEYS:
                if isinstance(v, str):
                    out[f"{k}_chars"] = len(v)
                elif isinstance(v, dict):           # e.g. message {role, content, thinking, tool_calls}
                    for kk, vv in v.items():
                        if isinstance(vv, str) and kk != "role":
                            out[f"{k}_{kk}_chars"] = len(vv)
                        elif isinstance(vv, list):
                            out[f"{k}_{kk}_count"] = len(vv)
                elif isinstance(v, list):
                    out[f"{k}_count"] = len(v)
                continue
            s = sanitize(v, dropped)
            if s is not _DROP:
                out[k] = s
        return out
    if isinstance(o, list):
        return [x for x in (sanitize(v, dropped) for v in o) if x is not _DROP]
    if isinstance(o, str):
        if IDENT.match(o):
            return o
        dropped[0] += 1
        return _DROP
    return o                                        # int, float, bool, None


_DROP = object()


def gate(summary: dict) -> None:
    """Refuse to write anything that could carry free text, reasoning or the canary."""
    text = json.dumps(summary, ensure_ascii=False)
    if CANARY_PATTERN.search(text):
        raise SystemExit("gate: canary marker found in a summary")

    def walk(o, path, in_prose):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in FORBIDDEN_KEYS:
                    raise SystemExit(f"gate: forbidden key {path}.{k}")
                walk(v, f"{path}.{k}", in_prose or k in ("limitations", "kind", "note"))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{path}[{i}]", in_prose)
        elif isinstance(o, str) and not in_prose and not IDENT.match(o):
            raise SystemExit(f"gate: non-identifier string at {path}")
    walk(summary, "", False)


def build_one(rel: str, declared_sha: str) -> dict:
    src = ROOT / rel
    raw = src.read_bytes()
    if hashlib.sha256(raw).hexdigest() != declared_sha:
        raise SystemExit(f"{rel}: SHA-256 differs from the declared hash; refusing to summarise")
    meta = SOURCES[rel]
    dropped = [0]
    body = sanitize(json.loads(raw.decode("utf-8")), dropped)
    summary = {
        "summary_of": rel, "source_sha256": declared_sha, "source_bytes": len(raw), "kind": meta["kind"],
        "limitations": meta["limitations"],
        "note": ("Sanitized by evaluation/public_summaries/build_public_summaries.py: numbers, booleans and identifier strings "
                 "only; every free-text field is replaced by its length. The source is local-only and is not distributed."),
        "dropped_non_identifier_strings": dropped[0],
        "data": body,
    }
    gate(summary)
    return summary


def render(summary: dict) -> str:
    return json.dumps(summary, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    declared = json.loads(BASELINE.read_text(encoding="utf-8"))["withheld_local_only"]
    if set(declared) != set(SOURCES):
        raise SystemExit("the declared local-only files differ from this builder's sources")
    ok = True
    for rel, meta in SOURCES.items():
        out = OUT_DIR / meta["summary"]
        if not (ROOT / rel).is_file():
            print(f"SKIP {rel}: local-only source absent (expected in a public clone); existing summary left as is")
            continue
        text = render(build_one(rel, declared[rel]["sha256"]))
        if a.check:
            same = out.is_file() and out.read_text(encoding="utf-8") == text
            ok &= same
            print(("OK   " if same else "DIFF ") + out.relative_to(ROOT).as_posix())
        else:
            out.write_bytes(text.encode("utf-8"))
            print(f"wrote {out.relative_to(ROOT).as_posix()} ({len(text)} chars)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
