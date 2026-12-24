"""Shared agent plumbing: dependency container, per-run scope, optional LLM interface, memoised deterministic
analysis and failure isolation.

Agents never import a concrete LLM or database; everything arrives through AgentDeps so the whole graph can run
with deterministic test doubles and no model loaded.

Design rules (from the Phase 3 reliability review):
- Anything that must survive a checkpoint/restart (e.g. which chunks were retrieved, i.e. which citations are
  legitimate) lives in graph STATE, never only in process memory. AgentDeps holds only rebuildable caches.
- Per-investigation data is keyed by investigation_id, so one long-lived AgentDeps can serve many investigations
  without leaking citations or analysis between them.
- SQLite / local-Qdrant handles are shared across LangGraph worker threads; every access goes through `deps.lock`.
"""
from __future__ import annotations

import functools
import hashlib
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional, Protocol

from aegis.rag.citations import CitationCheck, CitationRegistry
from aegis.rag.keyword_search import KnowledgeStore
from aegis.rag.models import RetrievalResult
from aegis.security.event_correlator import Correlation, correlate_all
from aegis.security.process_analysis import ProcessTree, build_process_tree, suspicious_lineage
from aegis.security.schemas import NormalizedEvent
from aegis.security.timeline import TimelineEntry, build_timeline

from aegis.graph.state import AgentRun


class Reasoner(Protocol):
    """Optional LLM interface. Output is ALWAYS treated as untrusted and validated by the caller."""
    def complete(self, system: str, prompt: str) -> str: ...


class Retriever(Protocol):
    def search(self, query: str, k: int = 5, mode: str = "hybrid", filters: Optional[dict] = None,
               rerank: bool = False) -> list[RetrievalResult]: ...


class Analysis:
    """Deterministic analysis of one dataset's events (shared by parallel specialists of one investigation)."""

    def __init__(self, events: list[NormalizedEvent]):
        self.events = events
        self.by_uid = {e.event_uid: e for e in events}
        self.correlations: list[Correlation] = correlate_all(events)
        self.tree: ProcessTree = build_process_tree(events)
        self.lineage = suspicious_lineage(self.tree)
        self.timeline: list[TimelineEntry] = build_timeline(events, self.correlations)
        # Fingerprint of the evidence base: detects the dataset changing between pause and resume.
        h = hashlib.sha256()
        for e in sorted(events, key=lambda x: x.event_uid):
            h.update(e.model_dump_json().encode())
        self.fingerprint = h.hexdigest()


def ref_of(r: RetrievalResult) -> dict:
    return {"ref": r.chunk_id, "doc_id": r.doc_id, "title": r.title, "source": r.source, "source_url": r.source_url}


@dataclass
class AgentDeps:
    load_events: Callable[[str], list[NormalizedEvent]]
    retriever: Optional[Retriever] = None
    store: Optional[KnowledgeStore] = None     # system of record: citation existence + structured lookups
    reasoner: Optional[Reasoner] = None
    retrieval_mode: str = "hybrid"
    retrieval_k: int = 5
    retrieval_description: str = "hybrid (sparse BM25 + lexical hashing-embedder baseline + exact IDs; NOT semantic dense retrieval)"
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _cache: dict[tuple[str, str], Analysis] = field(default_factory=dict, repr=False)

    def analysis(self, investigation_id: str, dataset: str) -> Analysis:
        with self.lock:
            key = (investigation_id, dataset)
            if key not in self._cache:
                self._cache[key] = Analysis(self.load_events(dataset))
            return self._cache[key]

    def release(self, investigation_id: str) -> None:
        with self.lock:
            for k in [k for k in self._cache if k[0] == investigation_id]:
                del self._cache[k]

    def check_citations(self, refs: Iterable[str], retrieved: Iterable[dict]) -> CitationCheck:
        """valid = exists in the store AND was retrieved during THIS investigation (per persisted state)."""
        if not self.store:
            return CitationCheck(valid=[], not_retrieved=[], unknown=list(dict.fromkeys(refs)))
        with self.lock:
            reg = CitationRegistry(self.store)
            reg.register_refs(retrieved)
            return reg.check(refs)

    def strip_invalid(self, text: str, retrieved: Iterable[dict]) -> str:
        if not self.store:
            return _strip_all(text)
        with self.lock:
            reg = CitationRegistry(self.store)
            reg.register_refs(retrieved)
            return reg.strip_invalid(text)


def _strip_all(text: str) -> str:
    from aegis.rag.citations import CITE_RE
    return CITE_RE.sub("[unverified citation removed]", text)


class RunScope:
    """What one agent invocation sees: its investigation's analysis + retrieval that records every retrieved chunk
    (returned into state so citation validity is checkpointed, not process-local)."""

    def __init__(self, deps: AgentDeps, state: dict):
        self.deps, self.state = deps, state
        self.investigation_id = state.get("investigation_id", "")
        self.retrieved: list[dict] = []
        self.reasoner, self.retrieval_mode = deps.reasoner, deps.retrieval_mode

    def analysis(self, dataset: Optional[str] = None) -> Analysis:
        return self.deps.analysis(self.investigation_id, dataset or self.state["dataset"])

    def retrieve(self, query: str, filters: Optional[dict] = None, k: Optional[int] = None) -> list[RetrievalResult]:
        if not self.deps.retriever:
            raise RuntimeError("no retriever configured")
        with self.deps.lock:  # SQLite/Qdrant handles are not thread-safe; parallel specialists serialise retrieval
            res = self.deps.retriever.search(query, k or self.deps.retrieval_k, self.deps.retrieval_mode, filters)
        self.retrieved += [ref_of(r) for r in res]
        return res

    def lookup_document(self, doc_id: str) -> list[RetrievalResult]:
        """Exact structured lookup (identifier verification). Counts as retrieval for citation purposes."""
        if not self.deps.store:
            raise RuntimeError("no knowledge store configured")
        with self.deps.lock:
            res = self.deps.store.document_chunks(doc_id)
        self.retrieved += [ref_of(r) for r in res]
        return res


def safe_node(agent: str, fn: Callable[[dict, RunScope], tuple[list[dict], dict]], deps: AgentDeps):
    """Wrap an agent body `fn(state, scope) -> (findings, detail)` as a graph node. An exception becomes an
    'error' AgentRun (never crashes the graph); the reviewer can then schedule a bounded re-run.
    Retrieved references are persisted even when the agent fails later (they were genuinely retrieved)."""
    @functools.wraps(fn)
    def node(state: dict) -> dict[str, Any]:
        it = state.get("iteration", 0)
        scope = RunScope(deps, state)
        try:
            findings, detail = fn(state, scope)
            run = AgentRun(agent=agent, iteration=it, status="ok", n_findings=len(findings), detail=detail)
            return {"findings": findings, "agent_runs": [run.model_dump(mode="json")], "retrieved": scope.retrieved}
        except Exception as ex:  # noqa: BLE001 - isolation boundary
            run = AgentRun(agent=agent, iteration=it, status="error", error=f"{type(ex).__name__}: {ex}")
            return {"findings": [], "agent_runs": [run.model_dump(mode="json")], "retrieved": scope.retrieved}
    return node
