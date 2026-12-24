"""Run the frozen evidence-policy pipeline (PROV-1.4 -> CTX-1.5 -> DL-2.0 -> AGG-2.4 -> COMP-1.5 -> TRIAGE-2.4) on a log file.

    python scripts/run_policy_pipeline.py datasets/synthetic/bruteforce_then_success.jsonl
    python scripts/run_policy_pipeline.py FILE --json            # the full summary as JSON
    python scripts/run_policy_pipeline.py FILE --out result.json

Deterministic, offline, no model. The file is treated as untrusted data; nothing in it is executed.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aegis.evaluation.evidence_policy.pipeline import investigate_file  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", help="JSON / JSONL / CSV / EVTX log file")
    ap.add_argument("--dataset", help="dataset name (default: file stem)")
    ap.add_argument("--json", action="store_true", help="print the full summary as JSON")
    ap.add_argument("--out", help="write the JSON summary to this file")
    a = ap.parse_args(argv)
    try:
        r = investigate_file(a.file, a.dataset)
    except Exception as e:
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    if a.out:
        Path(a.out).write_text(r.summary_json(), encoding="utf-8")
    if a.json:
        print(r.summary_json())
    else:
        s = r.summary()
        print(f"events: {s['events']} (load errors: {s['load_errors']})   labels from: {s['label_source']}")
        print(f"verdict:    {s['verdict']}  [{s['verdict_rule']}]")
        print(f"compromise: {s['compromise']}  [{s['compromise_rule']}]")
        print(f"triage:     {s['triage_priority']}  [{s['triage_tier']} / {s['triage_rule']}]")
        print("indicators:", ", ".join(f"{i['kind']}{'' if not i['explained'] else '(explained)'}" for i in s["indicators"]) or "none")
        if s["visibility_limitations"]:
            print("visibility limitations:", ", ".join(s["visibility_limitations"]))
        print("fingerprint:", r.fingerprint())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
