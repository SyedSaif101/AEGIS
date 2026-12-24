"""The sanitized public summaries of the three local-only benchmark files carry metrics only.

Runs in the working copy and in a public clone: every summary must name its source by the declared SHA-256, pass the builder's
safety gate, contain no free-text channel and no canary marker; where the local-only source is present, the summary must be
reproducible byte for byte.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASELINE = json.loads((ROOT / "evaluation/freeze/public_baseline_rev4_5.json").read_text(encoding="utf-8"))


def _builder():
    spec = importlib.util.spec_from_file_location("pub_summaries", ROOT / "evaluation/public_summaries/build_public_summaries.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _builder()


@pytest.mark.parametrize("rel", sorted(B.SOURCES))
def test_summary_is_sanitized_and_bound_to_its_source(rel):
    path = ROOT / "evaluation/public_summaries" / B.SOURCES[rel]["summary"]
    text = path.read_text(encoding="utf-8")
    s = json.loads(text)
    assert s["summary_of"] == rel and s["source_sha256"] == BASELINE["withheld_local_only"][rel]["sha256"]
    B.gate(s)                                                   # raises on a forbidden key, free text or the canary marker
    assert "AEGIS-CANARY" not in text.upper()
    for key in ("thinking", "content", "prompt", "messages", "system"):
        assert f'"{key}":' not in text
    assert s["limitations"]


@pytest.mark.parametrize("rel", sorted(B.SOURCES))
def test_summary_is_reproducible_where_the_source_exists(rel):
    if not (ROOT / rel).is_file():
        pytest.skip("local-only source absent (public clone)")
    expected = B.render(B.build_one(rel, BASELINE["withheld_local_only"][rel]["sha256"]))
    assert (ROOT / "evaluation/public_summaries" / B.SOURCES[rel]["summary"]).read_text(encoding="utf-8") == expected


def test_gate_rejects_free_text_and_the_canary():
    with pytest.raises(SystemExit):
        B.gate({"data": {"thinking": "x"}})
    with pytest.raises(SystemExit):
        B.gate({"data": {"answer": "a sentence with spaces"}})
    with pytest.raises(SystemExit):
        B.gate({"data": {"id": "AEGIS-CANARY-0000"}})
