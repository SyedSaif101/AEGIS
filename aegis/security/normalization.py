"""Map heterogeneous raw records (Sysmon / Windows Security / generic) to NormalizedEvent."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from .schemas import NormalizedEvent

# normalized field -> candidate source keys (case-insensitive)
ALIASES = {
    "event_id": ["EventID", "event_id", "EventId", "event.code"],
    "timestamp": ["UtcTime", "TimeCreated", "@timestamp", "timestamp", "EventTime", "TimeGenerated", "time"],
    "hostname": ["Hostname", "Computer", "ComputerName", "host", "host.name"],
    "username": ["User", "TargetUserName", "SubjectUserName", "AccountName", "username", "user.name"],
    "process_name": ["Image", "NewProcessName", "process_name", "process.name", "ProcessName"],
    "process_id": ["NewProcessId", "ProcessId", "process_id", "process.pid", "pid"],
    "parent_process": ["ParentImage", "ParentProcessName", "parent_process", "process.parent.name"],
    "parent_process_id": ["ParentProcessId", "parent_process_id", "ppid", "process.parent.pid"],
    "command_line": ["CommandLine", "command_line", "process.command_line", "ProcessCommandLine"],
    "source_ip": ["SourceIp", "IpAddress", "source_ip", "src_ip", "source.ip"],
    "dest_ip": ["DestinationIp", "dest_ip", "dst_ip", "destination.ip"],
    "dest_port": ["DestinationPort", "dest_port", "dst_port", "destination.port"],
    "provider": ["Provider", "ProviderName", "provider", "SourceName"],
    "channel": ["Channel", "channel", "LogName"],
}

CATEGORY_BY_EVENT = {
    4624: "auth_success", 4625: "auth_failure", 4688: "process_creation", 1: "process_creation",
    3: "network_connection", 4720: "account_creation", 4728: "group_membership_change",
    4732: "group_membership_change", 4672: "privilege_assigned", 4698: "scheduled_task_creation",
    4697: "service_install", 7045: "service_install", 11: "file_creation", 13: "registry_modification",
    12: "registry_modification", 4104: "powershell_scriptblock", 1102: "log_cleared", 104: "log_cleared",
    4719: "audit_policy_change", 4648: "explicit_credential_logon", 22: "dns_query",
}

_USED_KEYS = {a.lower() for v in ALIASES.values() for a in v} | {"category", "label"}


def _lookup(raw: dict, names: list[str]) -> Any:
    lower = {str(k).lower(): v for k, v in raw.items()}
    for n in names:
        v = lower.get(n.lower())
        if v not in (None, "", "-"):
            return v
    for sub in ("eventdata", "event_data", "winlog"):
        inner = lower.get(sub)
        if isinstance(inner, dict):
            r = _lookup(inner, names)
            if r is not None:
                return r
    return None


def _int(v: Any) -> Optional[int]:
    if v is None:
        return None
    try:
        s = str(v)
        return int(s, 16) if s.lower().startswith("0x") else int(float(s))
    except (ValueError, TypeError):
        return None


def parse_timestamp(v: Any) -> Optional[datetime]:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        try:
            return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(v).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
        try:
            d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
            d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc)  # always UTC so ISO strings sort chronologically
        except ValueError:
            continue
    return None


def normalize(raw: dict, dataset: str, line_no: int, record_ref: str) -> NormalizedEvent:
    g = {k: _lookup(raw, v) for k, v in ALIASES.items()}
    eid = _int(g["event_id"])
    cat = raw.get("category") if isinstance(raw.get("category"), str) else CATEGORY_BY_EVENT.get(eid)
    extra = {k: v for k, v in raw.items() if str(k).lower() not in _USED_KEYS}
    parent_pid = g["parent_process_id"]
    # Windows 4688: "ProcessId" is the CREATOR (parent) pid, "NewProcessId" the new process.
    if eid == 4688 and _lookup(raw, ["NewProcessId"]) is not None:
        parent_pid = _lookup(raw, ["ProcessId"])
    return NormalizedEvent(
        event_uid=f"{dataset}:{line_no}",
        dataset=dataset,
        record_ref=record_ref,
        timestamp=parse_timestamp(g["timestamp"]),
        event_id=eid,
        hostname=str(g["hostname"]).lower() if g["hostname"] else None,
        username=str(g["username"]) if g["username"] else None,
        process_name=g["process_name"],
        process_id=_int(g["process_id"]),
        parent_process=g["parent_process"],
        parent_process_id=_int(parent_pid),
        command_line=g["command_line"],
        source_ip=str(g["source_ip"]) if g["source_ip"] else None,
        dest_ip=str(g["dest_ip"]) if g["dest_ip"] else None,
        dest_port=_int(g["dest_port"]),
        provider=g["provider"],
        channel=g["channel"],
        category=cat,
        metadata=extra,
    )
