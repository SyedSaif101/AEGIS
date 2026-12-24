"""LangGraph investigation workflow.

supervisor -> [forensics | threat_intel | detection] (parallel fan-out) -> aggregator -> reviewer
reviewer -> supervisor (bounded loop, only to re-run failed specialists)
         -> human_review (interrupt; needs a checkpointer) -> reporter
         -> reporter
Checkpoints persist after every step, so an interrupted/paused investigation can be resumed by thread_id.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Optional

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from aegis.agents.aggregator import aggregate
from aegis.agents.base import AgentDeps, safe_node
from aegis.agents.detection import detection_agent
from aegis.agents.forensics import forensics_agent
from aegis.agents.reporter import build_report
from aegis.agents.reviewer import review
from aegis.agents.supervisor import supervisor_node
from aegis.agents.threat_intel import threat_intel_agent
from aegis.graph.state import SPECIALISTS, HumanDecision, InvestigationState, initial_state

AGENT_FNS = {"forensics": forensics_agent, "threat_intel": threat_intel_agent, "detection": detection_agent}


def route_after_supervisor(state: dict) -> list[str]:
    plan = [a for a in state.get("plan", []) if a in SPECIALISTS]
    return plan or ["aggregator"]  # nothing to run (e.g. iteration limit) -> go straight to aggregation


def route_after_review(state: dict, human_review_enabled: bool = True) -> str:
    if state.get("followups") and state.get("iteration", 1) < state.get("max_iterations", 2):
        return "supervisor"
    if state.get("needs_human") and human_review_enabled:
        return "human_review"
    return "reporter"


def human_review_node(state: dict) -> dict:
    """Pauses the graph (checkpointed) until a human decision is supplied via Command(resume=...).
    No side effects before interrupt(): on resume LangGraph re-runs this node from the top."""
    payload = {"investigation_id": state.get("investigation_id"), "reason": "high severity or unresolved issues",
               "review": state.get("review"), "ledger": state.get("ledger")}
    raw = interrupt(payload)
    decision = HumanDecision.model_validate(raw)  # malformed decisions raise rather than silently approving
    known = {f["finding_id"] for f in state.get("ledger", [])}
    unknown = [i for i in decision.rejected_finding_ids if i not in known]
    if unknown:
        raise ValueError(f"decision rejects unknown finding ids: {unknown}")
    return {"human_decision": decision.model_dump(mode="json"), "status": "running"}


def build_graph(deps: AgentDeps, checkpointer: Any = None, human_review: bool = True,
                agents: Optional[dict[str, Any]] = None):
    """`agents` overrides specialist bodies by name (dependency injection for tests/alternative implementations)."""
    fns = {**AGENT_FNS, **(agents or {})}
    if human_review and checkpointer is None:
        raise ValueError("human review requires a checkpointer (state must persist while waiting)")
    g = StateGraph(InvestigationState)
    g.add_node("supervisor", supervisor_node(deps))
    for name in SPECIALISTS:
        g.add_node(name, safe_node(name, fns[name], deps))
    g.add_node("aggregator", lambda s: aggregate(s, deps))
    g.add_node("reviewer", lambda s: review(s, deps))
    g.add_node("human_review", human_review_node)
    g.add_node("reporter", lambda s: build_report(s, deps))
    g.add_edge(START, "supervisor")
    g.add_conditional_edges("supervisor", route_after_supervisor, list(SPECIALISTS) + ["aggregator"])
    for name in SPECIALISTS:
        g.add_edge(name, "aggregator")
    g.add_edge("aggregator", "reviewer")
    g.add_conditional_edges("reviewer", lambda s: route_after_review(s, human_review),
                            ["supervisor", "human_review", "reporter"])
    g.add_edge("human_review", "reporter")
    g.add_edge("reporter", END)
    return g.compile(checkpointer=checkpointer)


def sqlite_checkpointer(path: str | Path):
    """Persistent checkpointer (SQLite file; put it on E:). Caller owns the connection lifetime."""
    from langgraph.checkpoint.sqlite import SqliteSaver
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), check_same_thread=False)
    return SqliteSaver(con)


class InvestigationStateError(RuntimeError):
    pass


def start_investigation(graph, investigation_id: str, dataset: str, question: str, max_iterations: int = 2) -> dict:
    """Start a NEW investigation. Refuses an existing thread id: the list channels use additive reducers, so re-using
    an id would silently merge old and new findings/citations."""
    cfg = {"configurable": {"thread_id": investigation_id}}
    if graph.checkpointer is not None and graph.get_state(cfg).values:
        raise InvestigationStateError(f"investigation {investigation_id!r} already exists; use resume_investigation or a new id")
    out = graph.invoke(initial_state(investigation_id, dataset, question, max_iterations), cfg)
    return _with_status(graph, cfg, out)


def resume_investigation(graph, investigation_id: str, decision: Optional[dict] = None) -> dict:
    """Resume a paused investigation (decision = HumanDecision dict) or continue an interrupted one (decision=None)."""
    cfg = {"configurable": {"thread_id": investigation_id}}
    snap = graph.get_state(cfg)
    if not snap.values:
        raise InvestigationStateError(f"no investigation {investigation_id!r} in the checkpoint store")
    if not snap.next:
        raise InvestigationStateError(f"investigation {investigation_id!r} is already complete")
    if decision is not None and "human_review" not in snap.next:
        raise InvestigationStateError(f"investigation {investigation_id!r} is not awaiting human review")
    if decision is None and "human_review" in snap.next:
        raise InvestigationStateError(f"investigation {investigation_id!r} needs a human decision to resume")
    if decision is not None:
        # Validate BEFORE it enters the graph: LangGraph persists the resume value as a pending write, so a malformed
        # decision that only failed inside the node would be replayed on every later resume (poisoned thread).
        d = HumanDecision.model_validate(decision)
        known = {f["finding_id"] for f in snap.values.get("ledger", [])}
        unknown = [i for i in d.rejected_finding_ids if i not in known]
        if unknown:
            raise ValueError(f"decision rejects unknown finding ids: {unknown}")
        decision = d.model_dump(mode="json")
    out = graph.invoke(Command(resume=decision) if decision is not None else None, cfg)
    return _with_status(graph, cfg, out)


def _with_status(graph, cfg, out: dict) -> dict:
    snap = graph.get_state(cfg)
    out = dict(out)
    if snap.next:  # paused at an interrupt
        out["status"] = "awaiting_human" if "human_review" in snap.next else "interrupted"
    return out
