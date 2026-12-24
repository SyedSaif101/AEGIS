"""Typed investigation state for the LangGraph workflow.

Domain objects are Pydantic models (validated, serialisable); the graph state itself is a TypedDict whose list
channels use reducers so parallel specialists can write concurrently without clobbering each other.
All values stored in the state are JSON-serialisable (model_dump(mode="json")) so any checkpointer can persist them.
"""
from __future__ import annotations

import hashlib
import operator
from typing import Annotated, Any, Literal, Optional, TypedDict

from pydantic import BaseModel, Field, StrictBool

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
FindingStatus = Literal["proposed", "validated", "rejected", "disputed"]
SPECIALISTS = ("forensics", "threat_intel", "detection")


class Finding(BaseModel):
    """One claim made by an agent. A finding is only 'validated' if its evidence checks out (see aggregator)."""
    finding_id: str
    agent: str
    kind: str                      # behaviour kind, technique_context, detection_coverage, ...
    claim: str
    severity: Severity = "info"
    confidence: float = 0.0        # heuristic score in [0,1] assigned by the aggregator; NOT a calibrated probability
    event_uids: list[str] = Field(default_factory=list)   # log evidence
    citations: list[str] = Field(default_factory=list)    # knowledge-base chunk ids (retrieved this investigation)
    attack_ids: list[str] = Field(default_factory=list)
    status: FindingStatus = "proposed"
    notes: list[str] = Field(default_factory=list)
    alternative_explanations: list[str] = Field(default_factory=list)  # benign hypotheses raised by the reviewer

    @staticmethod
    def make_id(agent: str, kind: str, claim: str, event_uids: list[str]) -> str:
        h = hashlib.sha256("|".join([agent, kind, claim, *sorted(event_uids)]).encode()).hexdigest()[:12]
        return f"F-{h}"


class AgentRun(BaseModel):
    agent: str
    iteration: int
    status: Literal["ok", "error", "skipped"]
    n_findings: int = 0
    error: Optional[str] = None
    detail: dict[str, Any] = Field(default_factory=dict)


class ReviewIssue(BaseModel):
    finding_id: Optional[str] = None
    type: str          # missing_evidence | unsupported_technique | uncorroborated_high_severity | agent_failure | fabricated_citation
    detail: str
    action: Literal["drop", "downgrade", "rerun", "note"] = "note"
    rerun_agent: Optional[str] = None


class Review(BaseModel):
    issues: list[ReviewIssue] = Field(default_factory=list)
    followups: list[str] = Field(default_factory=list)   # specialists to re-run
    approved: bool = True


class HumanDecision(BaseModel):
    approved: StrictBool  # no coercion: "yes"/1 must not count as approval
    reviewer: str = "analyst"
    notes: str = ""
    rejected_finding_ids: list[str] = Field(default_factory=list)


class Report(BaseModel):
    investigation_id: str
    dataset: str
    question: str
    summary: str
    verdict: Literal["malicious_activity_likely", "suspicious", "no_significant_findings", "inconclusive"]
    findings: list[Finding]
    rejected_findings: list[Finding] = Field(default_factory=list)
    timeline_markdown: str = ""
    recommendations: list[dict[str, Any]] = Field(default_factory=list)  # ALWAYS recommendations only
    limitations: list[str] = Field(default_factory=list)
    human_review: Optional[dict[str, Any]] = None
    iterations: int = 0
    agent_runs: list[dict[str, Any]] = Field(default_factory=list)


class InvestigationState(TypedDict, total=False):
    investigation_id: str
    dataset: str
    question: str
    iteration: int                                        # supervisor passes completed/started
    max_iterations: int
    plan: list[str]                                       # specialists chosen for the current pass
    findings: Annotated[list[dict], operator.add]         # appended by specialists (parallel-safe)
    agent_runs: Annotated[list[dict], operator.add]
    retrieved: Annotated[list[dict], operator.add]        # every chunk retrieved this investigation (citation whitelist)
    evidence_fingerprint: str                             # hash of the analysed events (detects change before resume)
    ledger: list[dict]                                    # aggregator output: deduplicated, validated findings
    review: dict
    followups: list[str]
    needs_human: bool
    human_decision: dict
    report: dict
    status: str                                           # running | awaiting_human | complete | failed
    stop_reason: str


def initial_state(investigation_id: str, dataset: str, question: str, max_iterations: int = 2) -> InvestigationState:
    if not isinstance(max_iterations, int) or not 1 <= max_iterations <= 10:
        raise ValueError("max_iterations must be an int in [1, 10]")
    if not investigation_id or not dataset:
        raise ValueError("investigation_id and dataset are required")
    return InvestigationState(investigation_id=investigation_id, dataset=dataset, question=question, iteration=0,
                              max_iterations=max_iterations, plan=[], findings=[], agent_runs=[], retrieved=[], ledger=[],
                              followups=[], needs_human=False, status="running")
