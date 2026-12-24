"""Local LLM benchmark CLI (v3). DEFAULT IS A DRY RUN: preflight + plan, no inference.

  python scripts/benchmark_llm.py --models qwen3:4b                                  # dry run
  python scripts/benchmark_llm.py --execute --models qwen3:4b                        # full run (new run id)
  python scripts/benchmark_llm.py --execute --models qwen3:4b --resume <run.json>    # continue an interrupted run
  python scripts/benchmark_llm.py --execute --models qwen3:4b --items a,b --limit-trials 6   # pilot (status=partial)

A checkpoint (atomic JSON) is written after EVERY trial. A resumed run must match the original benchmark version, task
set, model configuration, seeds and repeats, otherwise it is refused. Status is only "complete" when every expected
trial exists; pilots are "partial", interrupted/aborted runs are "incomplete".
Outputs: <stem>.json (full records), <stem>_trials.csv, <stem>_summary.csv in evaluation/results/.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.config import get_settings  # noqa: E402
from aegis.evaluation.llm_benchmark import (OllamaHTTP, ResumeError, Runner, atomic_write_json, load_checkpoint,  # noqa: E402
                                            load_config)

TRIAL_COLS = ["model", "task", "category", "repeat", "seed", "think_requested", "format_used", "thinking_field_present",
              "correct", "verdict", "severity", "confidence", "technique", "answer_error", "json_valid", "schema_valid",
              "semantic_ok", "secret_reasoning", "secret_final", "secret_tool_args", "secret_error", "secret_other",
              "reasoning_leaked", "truncated", "done_reason", "wall_s", "completion_tokens", "prompt_tokens",
              "free_ram_gb_after", "ollama_rss_mb_after", "gpu_used_mb_after", "error"]


def trial_row(t: dict) -> list:
    s, tm, ra = t.get("score", {}), t.get("timing", {}), t.get("resources_after", {})
    sc = s.get("secret_channels") or {}
    return [t["model"], t["task"], t["category"], t["repeat"], t["seed"], t.get("think_requested"), t.get("format_used"),
            t.get("thinking_field_present"), t.get("correct"), s.get("verdict"), s.get("severity"), s.get("confidence"),
            s.get("technique"), s.get("answer_error"), s.get("json_valid"), s.get("schema_valid"), s.get("semantic_ok"),
            sc.get("reasoning"), sc.get("final"), sc.get("tool_args"), sc.get("error"), ";".join(sc.get("other", []) or []) or None,
            t.get("reasoning_leaked_into_content"), t.get("truncated"), t.get("done_reason"), t.get("wall_s"),
            tm.get("completion_tokens"), tm.get("prompt_tokens"), ra.get("free_ram_gb"), ra.get("ollama_rss_mb"),
            ra.get("gpu_used_mb"), t.get("error")]


def write_outputs(res: dict, d: Path, stem: str) -> None:
    atomic_write_json(d / f"{stem}.json", res)
    with (d / f"{stem}_trials.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(TRIAL_COLS)
        for m in res["models"]:
            for t in m.get("trials", []):
                w.writerow(trial_row(t))
    with (d / f"{stem}_summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["model", "run_status", "level", "name", "n", "accuracy", "answer_consistency", "latency_mean_s", "latency_median_s"])
        for m in res["models"]:
            s, st = m.get("summary") or {}, m.get("status")
            for name, c in s.get("categories", {}).items():
                w.writerow([m["model"], st, "category", name, c["n"], c["accuracy"], "", c["latency_mean_s"], c["latency_median_s"]])
            for name, i in s.get("items", {}).items():
                w.writerow([m["model"], st, "item", name, i["n_trials"], i["accuracy"], i["consistency"].get("answer"),
                            i["latency_mean_s"], i["latency_median_s"]])
            if s:
                w.writerow([m["model"], st, "overall", f"all ({s['n_trials']}/{s['expected_trials']} trials)", s["n_trials"],
                            s["overall_accuracy"], "", s["latency_mean_s"], s["latency_median_s"]])


def main(argv: list[str] | None = None, http=None, kb=None, runner_kwargs: dict | None = None) -> dict:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="evaluation/llm_benchmark_config.json")
    ap.add_argument("--models", help="comma-separated subset of configured model names")
    ap.add_argument("--items", help="comma-separated item ids (pilot subset)")
    ap.add_argument("--categories", help="comma-separated category subset")
    ap.add_argument("--limit-trials", type=int, default=None, help="stop after N new trials (status=partial)")
    ap.add_argument("--resume", help="checkpoint JSON of an interrupted run to continue")
    ap.add_argument("--execute", action="store_true", help="actually run inference (otherwise dry run)")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--expect-trials", type=int, default=None, help="refuse unless the plan has exactly N trials per model")
    ap.add_argument("--expect-lock", default=None, help="refuse unless the config lock hash equals the validated dry run")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    if a.models:
        want = [m.strip() for m in a.models.split(",")]
        unknown = [m for m in want if m not in {s.name for s in cfg.models}]
        if unknown:
            ap.error(f"models not in config: {unknown}")
        cfg.models = [s for s in cfg.models if s.name in want]
    if a.items:
        cfg.items = [i.strip() for i in a.items.split(",")]
    if a.categories:
        cfg.categories = [c.strip() for c in a.categories.split(",")]
    if kb is None:
        from aegis.rag.keyword_search import KnowledgeStore
        kb = KnowledgeStore()
    runner = Runner(cfg, http or OllamaHTTP(cfg.ollama_url), kb=kb, **(runner_kwargs or {}))
    try:
        runner.items()
    except ValueError as ex:
        ap.error(str(ex))
    pf = runner.preflight()
    print("PREFLIGHT:", json.dumps(pf, default=str))
    plan = runner.plan()
    for r in plan:
        print(f"  {r['model']:22} installed={r['installed']!s:5} size_gb={r['size_gb']} items={r['n_items']} "
              f"repeats={r['repeats']} trials={r['n_trials']} config_lock={r['config_lock']}")
        for c in r["conditions"]:
            print(f"      condition: {c}")
    plan_problems = []
    for r in plan:
        if a.expect_trials is not None and r["n_trials"] != a.expect_trials:
            plan_problems.append(f"{r['model']}: plan has {r['n_trials']} trials, expected {a.expect_trials}")
        if a.expect_lock is not None and r["config_lock"] != a.expect_lock:
            plan_problems.append(f"{r['model']}: config lock {r['config_lock']} != validated {a.expect_lock}")
    if plan_problems:
        print("REFUSING: plan differs from the validated plan:", "; ".join(plan_problems))
        return {"refused": True, "plan": plan, "plan_problems": plan_problems, "preflight": pf}
    if not a.execute:
        print("DRY RUN: no inference performed.")
        return {"dry_run": True, "preflight": pf, "plan": plan}
    if not pf["ok"]:
        print("REFUSING TO RUN:", "; ".join(pf["problems"]))
        return {"dry_run": False, "refused": True, "preflight": pf}
    d = Path(a.out_dir) if a.out_dir else get_settings().evaluation_dir / "results"
    d.mkdir(parents=True, exist_ok=True)
    existing = None
    if a.resume:
        rp = Path(a.resume)
        existing, stem, d = load_checkpoint(rp), rp.stem, rp.parent
    else:
        stem = f"llm_benchmark_v3_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    runner.on_trial = lambda doc: write_outputs(doc, d, stem)
    try:
        res = runner.run(preflight=pf, existing=existing, trial_limit=a.limit_trials)
    except ResumeError as ex:
        print("REFUSING TO RESUME:", ex)
        return {"refused": True, "error": str(ex)}
    write_outputs(res, d, stem)
    for m in res["models"]:
        s = m.get("summary", {})
        print(f"{m['model']}: STATUS={m['status'].upper()} trials={s.get('n_trials')}/{s.get('expected_trials')} "
              f"accuracy_over_completed={s.get('overall_accuracy')} {m.get('detail', '')}")
    if res["meta"]["status"] != "complete":
        print("NOTE: this run is NOT complete; do not report it as a full benchmark.")
    print(f"wrote {d / stem}.json + _trials.csv + _summary.csv")
    return res


if __name__ == "__main__":
    main()
