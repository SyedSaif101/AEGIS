"""Chronological timeline reconstruction with correlation annotations."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from .event_correlator import Correlation
from .schemas import NormalizedEvent


class TimelineEntry(BaseModel):
    timestamp: Optional[datetime]
    event_uid: str
    host: Optional[str] = None
    category: Optional[str] = None
    description: str
    annotations: list[str] = Field(default_factory=list)  # correlation kinds that include this event


def describe(e: NormalizedEvent) -> str:
    u = e.username or "unknown user"
    c = e.category or f"event {e.event_id}"
    if c == "process_creation":
        return f"{u} started {e.process_name} (pid {e.process_id}) from {e.parent_process or 'unknown parent'}: {(e.command_line or '')[:140]}"
    if c in ("auth_success", "auth_failure"):
        return f"{c.replace('_', ' ')} for {u}" + (f" from {e.source_ip}" if e.source_ip else "")
    if c == "network_connection":
        return f"{e.process_name} connected to {e.dest_ip}:{e.dest_port}"
    return f"{c} ({u})"


def build_timeline(events: list[NormalizedEvent], correlations: Optional[list[Correlation]] = None,
                   start: Optional[datetime] = None, end: Optional[datetime] = None) -> list[TimelineEntry]:
    ann: dict[str, list[str]] = {}
    for c in correlations or []:
        for uid in c.event_uids:
            ann.setdefault(uid, [])
            if c.kind not in ann[uid]:
                ann[uid].append(c.kind)
    sel = [e for e in events if (start is None or (e.timestamp and e.timestamp >= start))
           and (end is None or (e.timestamp and e.timestamp <= end))]
    sel.sort(key=lambda e: (e.timestamp is None, e.timestamp, e.event_uid))  # events without time sort last, stable
    return [TimelineEntry(timestamp=e.timestamp, event_uid=e.event_uid, host=e.hostname, category=e.category,
                          description=describe(e), annotations=ann.get(e.event_uid, [])) for e in sel]


def render_markdown(tl: list[TimelineEntry]) -> str:
    rows = ["| Time (UTC) | Host | Event | Notes | Ref |", "|---|---|---|---|---|"]
    for t in tl:
        ts = t.timestamp.strftime("%Y-%m-%d %H:%M:%S") if t.timestamp else "unknown"
        rows.append(f"| {ts} | {t.host or ''} | {t.description.replace('|', '/')} | {', '.join(t.annotations)} | `{t.event_uid}` |")
    return "\n".join(rows)
