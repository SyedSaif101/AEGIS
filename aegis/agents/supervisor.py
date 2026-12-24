"""Supervisor: decides which specialists run on each pass. Deterministic by default; an optional LLM may propose a
subset, but its output is untrusted: it is parsed strictly and falls back to the deterministic plan on any problem."""
from __future__ import annotations

import json
import re
from typing import Optional

from aegis.graph.state import SPECIALISTS

from .base import AgentDeps

SYSTEM = ("You are the supervisor of a security investigation. Choose which specialist agents to run. "
          'Reply with JSON only: {"agents": [..]} using names from the provided list.')


def parse_plan(text: str) -> Optional[list[str]]:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        agents = json.loads(m.group(0)).get("agents")
    except (ValueError, AttributeError):
        return None
    if not isinstance(agents, list) or not all(isinstance(a, str) for a in agents):
        return None
    chosen = [a for a in SPECIALISTS if a in agents]  # whitelist + canonical order; unknown names ignored
    return chosen or None


def supervisor_node(deps: AgentDeps):
    def node(state: dict) -> dict:
        it = state.get("iteration", 0) + 1
        mx = state.get("max_iterations", 2)
        if it > mx:  # hard guard independent of routing logic
            return {"iteration": it, "plan": [], "stop_reason": "iteration_limit"}
        extra: dict = {}
        if it == 1:
            try:  # fingerprint the evidence once; reporter re-checks it (dataset may change while paused)
                extra["evidence_fingerprint"] = deps.analysis(state["investigation_id"], state["dataset"]).fingerprint
            except Exception:  # noqa: BLE001 - specialists will surface the load failure via the retry loop
                extra["evidence_fingerprint"] = ""
            plan = list(SPECIALISTS)
            if deps.reasoner:
                try:
                    llm = parse_plan(deps.reasoner.complete(SYSTEM, f"Agents: {list(SPECIALISTS)}\nQuestion: {state.get('question', '')}"))
                except Exception:  # noqa: BLE001 - LLM failure must not stop the investigation
                    llm = None
                if llm:
                    plan = llm
        else:
            plan = [a for a in SPECIALISTS if a in state.get("followups", [])]
        return {"iteration": it, "plan": plan, "followups": [], **extra}
    return node
