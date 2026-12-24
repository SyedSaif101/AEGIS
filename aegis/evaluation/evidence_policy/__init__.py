"""Deterministic implementations of the FROZEN research policies (design revision 4.8, frozen 2026-12-22; all six policy sections are
byte-identical to revision 4.7: PROV-1.4, CTX-1.5, AGG-2.4, TRIAGE-2.4 and DL-2.0 equal revisions 4.5 / 4.6; COMP-1.5 §5.8 has the
Session evidence rules of revision 4.7; revision 4.8 only reconciled the gold triage of row 8c / draft D4).

Specification: `docs/experiment_design_qwen_roles.md` §5 (frozen; verify with `python -I evaluation/freeze/verify_frozen_spec.py`).
Each submodule implements exactly one policy and records the SHA-256 of the frozen specification section it implements.

Implemented so far: PROV-1.4 (`prov`, signed off 2026-12-05), CTX-1.5 (`ctx`, signed off 2026-12-05), AGG-2.4 (`agg`, signed off
2026-12-16), COMP-1.5 (`comp`, signed off 2026-12-19) and TRIAGE-2.4 (`triage`, implemented 2026-12-21,
awaiting owner sign-off). Not yet implemented: DL-2.0.
No LLM is involved anywhere in these modules.
"""
