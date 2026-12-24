"""Structure-aware chunking. Document metadata is copied onto every chunk; each chunk is prefixed with its title
so that retrieval of a mid-document chunk still carries identifying context."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .models import Chunk, Document

MAX_CHARS = 1400
OVERLAP = 150


def _split(text: str, max_chars: int = MAX_CHARS, overlap: int = OVERLAP) -> list[str]:
    text = text.strip()
    if len(text) <= max_chars:
        return [text] if text else []
    paras = re.split(r"\n\s*\n", text)
    out, cur = [], ""
    for p in paras:
        while len(p) > max_chars:  # hard-split an over-long paragraph on sentence-ish boundaries
            cut = max(p.rfind(". ", 0, max_chars), p.rfind("\n", 0, max_chars))
            cut = cut + 1 if cut > max_chars // 2 else max_chars
            piece, p = p[:cut], p[cut:].lstrip()
            if cur:
                out.append(cur)
                cur = ""
            out.append(piece)
        if len(cur) + len(p) + 2 <= max_chars:
            cur = f"{cur}\n\n{p}".strip()
        else:
            if cur:
                out.append(cur)
            cur = p
    if cur:
        out.append(cur)
    if overlap and len(out) > 1:  # prepend tail of the previous chunk for continuity
        out = [out[0]] + [out[i - 1][-overlap:].lstrip() + " " + out[i] for i in range(1, len(out))]
    return out


def _sections(d: Document) -> list[tuple[str, str]]:
    if d.doc_type == "technique":
        x = d.extra
        head = (f"{d.title}. Tactics: {', '.join(x.get('tactics', []))}. Platforms: {', '.join(x.get('platforms', []))}. "
                f"Data sources: {', '.join(x.get('data_sources', []))[:300]}")
        secs = [("overview", head + "\n\n" + d.text)]
        if x.get("detection"):
            secs.append(("detection", "Detection guidance. " + x["detection"]))
        return secs
    if d.doc_type == "sigma_rule":
        return [("rule", d.text)]
    return [("body", d.text)]


def chunk_document(d: Document, ingested_at: str | None = None) -> list[Chunk]:
    ts = ingested_at or datetime.now(timezone.utc).isoformat()
    chunks: list[Chunk] = []
    n = 0
    for section, text in _sections(d):
        for piece in _split(text):
            body = piece if piece.startswith(d.title) else f"{d.title}\n{piece}"
            chunks.append(Chunk(chunk_id=f"{d.doc_id}#{n}", doc_id=d.doc_id, ordinal=n, section=section, text=body,
                                source=d.source, title=d.title, doc_type=d.doc_type, source_url=d.source_url,
                                attack_ids=d.attack_ids, sigma_id=d.sigma_id, cve_ids=d.cve_ids, ingested_at=ts))
            n += 1
    return chunks
