"""Citation registry and validation. A citation is only valid if it names a chunk/document that was actually
retrieved in this investigation AND still exists in the knowledge store (no fabricated citations)."""
from __future__ import annotations

import re
from typing import Iterable

from pydantic import BaseModel

from .keyword_search import KnowledgeStore
from .models import RetrievalResult

CITE_RE = re.compile(r"\[@([A-Za-z0-9_:.\-#]+)\]")


class Citation(BaseModel):
    ref: str            # chunk_id or doc_id
    doc_id: str
    title: str
    source: str
    source_url: str | None = None


class CitationCheck(BaseModel):
    valid: list[str]
    not_retrieved: list[str]   # exists in store but was never retrieved for this investigation
    unknown: list[str]         # does not exist anywhere -> fabricated


class CitationRegistry:
    def __init__(self, store: KnowledgeStore):
        self.store = store
        self._seen: dict[str, Citation] = {}

    def register(self, results: Iterable[RetrievalResult]) -> None:
        for r in results:
            c = Citation(ref=r.chunk_id, doc_id=r.doc_id, title=r.title, source=r.source, source_url=r.source_url)
            self._seen[r.chunk_id] = c
            self._seen.setdefault(r.doc_id, c)

    def register_refs(self, refs: Iterable[dict]) -> None:
        """Re-register citations from persisted references (e.g. graph state restored from a checkpoint)."""
        for d in refs:
            c = Citation.model_validate(d)
            self._seen[c.ref] = c
            self._seen.setdefault(c.doc_id, c)

    def resolve(self, ref: str) -> Citation | None:
        return self._seen.get(ref)

    def check(self, refs: Iterable[str]) -> CitationCheck:
        valid, not_ret, unknown = [], [], []
        for ref in dict.fromkeys(refs):
            exists = self.store.get_chunk(ref) is not None or self.store.get_document(ref) is not None
            if not exists:
                unknown.append(ref)
            elif ref in self._seen:
                valid.append(ref)
            else:
                not_ret.append(ref)
        return CitationCheck(valid=valid, not_retrieved=not_ret, unknown=unknown)

    def check_text(self, text: str) -> CitationCheck:
        return self.check(CITE_RE.findall(text))

    def strip_invalid(self, text: str) -> str:
        ok = set(self.check_text(text).valid)
        return CITE_RE.sub(lambda m: m.group(0) if m.group(1) in ok else "[unverified citation removed]", text)
