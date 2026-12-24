"""Deterministic event correlation. Every Correlation cites the concrete event_uids that support it."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from pydantic import BaseModel, Field

from .process_analysis import build_process_tree, command_features
from .schemas import NormalizedEvent


class Correlation(BaseModel):
    kind: str  # bruteforce | success_after_failures | process_network | encoded_powershell | persistence_task | account_change
    summary: str
    event_uids: list[str]
    entities: dict[str, str] = Field(default_factory=dict)
    start: Optional[datetime] = None
    end: Optional[datetime] = None
    attack_hints: list[str] = Field(default_factory=list)  # candidate technique IDs, to be verified downstream


def _span(evs: list[NormalizedEvent]):
    ts = [e.timestamp for e in evs if e.timestamp]
    return (min(ts), max(ts)) if ts else (None, None)


def correlate_authentication(events: list[NormalizedEvent], fail_threshold: int = 5,
                             window: timedelta = timedelta(minutes=10)) -> list[Correlation]:
    out: list[Correlation] = []
    fails: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    succ: list[NormalizedEvent] = []
    for e in sorted(events, key=lambda x: (x.timestamp is None, x.timestamp, x.event_uid)):
        if e.category == "auth_failure" and e.source_ip:
            fails[(e.hostname, e.source_ip)].append(e)
        elif e.category == "auth_success" and e.source_ip:
            succ.append(e)
    for (host, ip), fl in fails.items():
        # sliding window over failures
        i = 0
        best: list[NormalizedEvent] = []
        for j, e in enumerate(fl):
            while fl[i].timestamp and e.timestamp and e.timestamp - fl[i].timestamp > window:
                i += 1
            if j - i + 1 > len(best):
                best = fl[i:j + 1]
        if len(best) >= fail_threshold:
            s, t = _span(best)
            users = sorted({e.username for e in best if e.username})
            out.append(Correlation(kind="bruteforce", summary=f"{len(best)} failed logons from {ip} against {host} "
                                   f"within {window}; accounts: {', '.join(users[:5])}",
                                   event_uids=[e.event_uid for e in best], entities={"host": str(host), "source_ip": ip},
                                   start=s, end=t, attack_hints=["T1110"]))
            later = [x for x in succ if x.hostname == host and x.source_ip == ip and x.timestamp and t
                     and x.timestamp >= best[0].timestamp and x.timestamp - t <= window]
            for x in later:
                out.append(Correlation(kind="success_after_failures",
                                       summary=f"Successful logon for {x.username} from {ip} on {host} after {len(best)} failures",
                                       event_uids=[x.event_uid] + [e.event_uid for e in best],
                                       entities={"host": str(host), "source_ip": ip, "user": str(x.username)},
                                       start=best[0].timestamp, end=x.timestamp, attack_hints=["T1110", "T1078"]))
    return out


def correlate_process_network(events: list[NormalizedEvent], max_gap: timedelta = timedelta(minutes=5)) -> list[Correlation]:
    """Link a network connection to the process-creation of the same host/pid that preceded it."""
    out = []
    creates = {}
    for e in events:
        if e.category == "process_creation" and e.process_id is not None:
            creates.setdefault((e.hostname, e.process_id), []).append(e)
    for n in events:
        if n.category != "network_connection" or n.process_id is None:
            continue
        cands = [c for c in creates.get((n.hostname, n.process_id), [])
                 if c.timestamp and n.timestamp and c.timestamp <= n.timestamp <= c.timestamp + max_gap]
        if cands:
            c = max(cands, key=lambda x: x.timestamp)
            out.append(Correlation(kind="process_network",
                                   summary=f"{c.process_name} (pid {c.process_id}) connected to {n.dest_ip}:{n.dest_port}",
                                   event_uids=[c.event_uid, n.event_uid],
                                   entities={"host": str(n.hostname), "dest_ip": str(n.dest_ip), "process": str(c.process_name)},
                                   start=c.timestamp, end=n.timestamp))
    return out


def correlate_behaviours(events: list[NormalizedEvent]) -> list[Correlation]:
    """Command-line / account-change driven correlations using deterministic feature extraction."""
    out = []
    for e in events:
        if e.category == "process_creation" and e.command_line:
            f = command_features(e.command_line)
            if f.encoded_command:
                out.append(Correlation(kind="encoded_powershell", summary="Encoded PowerShell command: " + "; ".join(f.reasons),
                                       event_uids=[e.event_uid], entities={"host": str(e.hostname), "process": str(e.process_name)},
                                       start=e.timestamp, end=e.timestamp, attack_hints=["T1059.001", "T1027"]))
            if f.persistence_task:
                out.append(Correlation(kind="persistence_task", summary="Scheduled task creation via schtasks",
                                       event_uids=[e.event_uid], entities={"host": str(e.hostname), "user": str(e.username)},
                                       start=e.timestamp, end=e.timestamp, attack_hints=["T1053.005"]))
        elif e.category in ("account_creation", "group_membership_change"):
            out.append(Correlation(kind="account_change", summary=f"{e.category} on {e.hostname}",
                                   event_uids=[e.event_uid], entities={"host": str(e.hostname)},
                                   start=e.timestamp, end=e.timestamp,
                                   attack_hints=["T1136.001"] if e.category == "account_creation" else ["T1098"]))
        elif e.category == "scheduled_task_creation":
            out.append(Correlation(kind="persistence_task", summary="Scheduled task created (Windows event 4698)",
                                   event_uids=[e.event_uid], entities={"host": str(e.hostname)},
                                   start=e.timestamp, end=e.timestamp, attack_hints=["T1053.005"]))
    return out


def correlate_all(events: list[NormalizedEvent]) -> list[Correlation]:
    res = correlate_authentication(events) + correlate_process_network(events) + correlate_behaviours(events)
    return sorted(res, key=lambda c: (c.start is None, c.start, c.kind))


def group_by_entity(events: list[NormalizedEvent]) -> dict[str, list[str]]:
    """Index event_uids by entity ('host:x', 'user:x', 'ip:x') for pivoting."""
    idx: dict[str, list[str]] = defaultdict(list)
    for e in events:
        for k, v in (("host", e.hostname), ("user", e.username), ("ip", e.source_ip), ("ip", e.dest_ip)):
            if v:
                idx[f"{k}:{v}"].append(e.event_uid)
    return dict(idx)
