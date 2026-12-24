"""Core RAG data models. Metadata is carried on every chunk so it is never lost during chunking."""
from __future__ import annotations

import hashlib
import re
from typing import Any, Optional

from pydantic import BaseModel, Field


class Document(BaseModel):
    doc_id: str                      # stable, e.g. "attack:T1059.001", "sigma:<uuid>", "nist:sp800-61r3"
    source: str                      # "mitre_attack" | "sigma" | "nist" | "nvd" | "cisa_kev"
    title: str
    doc_type: str                    # technique | tactic | sigma_rule | guidance | cve | kev
    text: str
    source_url: Optional[str] = None
    version: Optional[str] = None
    published: Optional[str] = None
    modified: Optional[str] = None
    attack_ids: list[str] = Field(default_factory=list)   # technique IDs (T1059.001)
    sigma_id: Optional[str] = None
    cve_ids: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    @property
    def content_hash(self) -> str:
        return hashlib.sha256((self.title + "\n" + self.text + "\n" + (self.version or "")).encode("utf-8")).hexdigest()


class Chunk(BaseModel):
    chunk_id: str                    # "<doc_id>#<n>"
    doc_id: str
    ordinal: int
    section: str = "body"
    text: str
    source: str
    title: str
    doc_type: str
    source_url: Optional[str] = None
    attack_ids: list[str] = Field(default_factory=list)
    sigma_id: Optional[str] = None
    cve_ids: list[str] = Field(default_factory=list)
    ingested_at: Optional[str] = None


class RetrievalResult(BaseModel):
    chunk_id: str
    doc_id: str
    text: str
    title: str
    source: str
    doc_type: str
    source_url: Optional[str] = None
    score: float
    attack_ids: list[str] = Field(default_factory=list)
    sigma_id: Optional[str] = None
    cve_ids: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)  # per-retriever ranks/scores


ATTACK_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
SIGMA_ID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
