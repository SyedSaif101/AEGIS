"""E1 near-duplicate threshold sensitivity, computed CORRECTLY (read-only; prints only; writes nothing; no inference).

Why this exists: e1_leakage_audit.py's `near_duplicate_threshold_sensitivity` block unions each threshold's pairs ON TOP OF
the already-built 0.6 families, so every threshold above 0.6 inherits the 0.6 edges (its stored "jaccard>=0.7" row reports
1,210 families; the correct value is 1,224). The v1 audit JSON is kept unchanged as a historical artefact; this script
recomputes each threshold from scratch: `related` links (incl. ids absent from the corpus) + same-logsource detection-token
Jaccard >= t + identical normalized titles. 0.6 is a DESIGN CHOICE for this corpus, not a universal standard.

    .venv\\Scripts\\python -I evaluation/audits/e1_threshold_sensitivity.py
"""
import importlib.util
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("e1_audit", HERE / "e1_leakage_audit.py")
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)          # module-level definitions only; its main() (which writes files) is NOT called
import yaml  # noqa: E402

THRESHOLDS = (0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)


def main():
    rules, dup_ids = {}, 0
    for p in sorted(A.SIGMA.rglob("*.yml")):
        r = yaml.safe_load(p.read_text(encoding="utf-8", errors="replace"))   # untrusted data: safe_load only
        if isinstance(r, dict) and "detection" in r and "title" in r and r.get("id"):
            dup_ids += str(r["id"]) in rules
            rules[str(r["id"])] = r
    items = {}
    for rid, r in rules.items():
        ls = r.get("logsource") or {}
        items[rid] = {"tok": A.flat_detection_tokens(r["detection"]),
                      "ls": ", ".join(f"{k}={ls[k]}" for k in ("product", "category", "service") if k in ls),
                      "title": re.sub(r"[^a-z0-9]+", " ", str(r["title"]).lower()).strip(),
                      "rel": [str(x.get("id")) for x in (r.get("related") or []) if isinstance(x, dict) and x.get("id")]}
    ids = sorted(items)
    by_ls = defaultdict(list)
    for i in ids:
        by_ls[items[i]["ls"]].append(i)
    pairs, title_pairs = [], []
    for g in by_ls.values():
        for x, a in enumerate(g):
            for b in g[x + 1:]:
                ta, tb = items[a]["tok"], items[b]["tok"]
                if ta and tb:
                    pairs.append((a, b, len(ta & tb) / len(ta | tb)))
                if items[a]["title"] == items[b]["title"]:
                    title_pairs.append((a, b))

    def families(th):
        u = A.UF()
        for i in ids:
            u.find(i)
            for o in items[i]["rel"]:
                u.union(i, o)
        e = 0
        for a, b, j in pairs:
            if th is not None and j >= th:
                u.union(a, b)
                e += 1
        for a, b in title_pairs:
            u.union(a, b)
        comps = [[i for i in c if i in items] for c in A.components(u, list(u.p))]
        s = A.size_stats([c for c in comps if c])
        return e, s["n_components"], s["largest"][:5], s["rules_in_components_ge10"]

    print(f"rules {len(rules)}; duplicate ids overwritten {dup_ids}; same-title pairs {len(title_pairs)}")
    print("threshold | jaccard edges | families | largest 5 | rules in families >= 10")
    print("related only |", *families(None), sep=" ")
    for th in THRESHOLDS:
        print(th, "|", *families(th), sep=" ")


if __name__ == "__main__":
    main()
