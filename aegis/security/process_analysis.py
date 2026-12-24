"""Process-tree construction and command-line feature extraction (static analysis only; nothing is executed)."""
from __future__ import annotations

import base64
import re
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from .schemas import NormalizedEvent

_CREATE = {"process_creation"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mspub.exe", "onenote.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
LOLBINS = {"certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe", "mshta.exe", "schtasks.exe",
           "wmic.exe", "msbuild.exe", "installutil.exe", "net.exe", "net1.exe", "whoami.exe", "reg.exe"}


def base_name(path: Optional[str]) -> str:
    return re.split(r"[\\/]", path)[-1].lower() if path else ""


class ProcNode(BaseModel):
    key: str  # "<host>|<pid>|<n>" unique per process instance (pid reuse safe)
    host: Optional[str]
    pid: Optional[int]
    name: str
    image: Optional[str] = None
    command_line: Optional[str] = None
    user: Optional[str] = None
    start: Optional[datetime] = None
    event_uids: list[str] = Field(default_factory=list)
    parent_key: Optional[str] = None
    child_keys: list[str] = Field(default_factory=list)
    observed: bool = True  # False = inferred parent never seen creating itself


class ProcessTree(BaseModel):
    nodes: dict[str, ProcNode] = Field(default_factory=dict)
    roots: list[str] = Field(default_factory=list)

    def ancestry(self, key: str) -> list[ProcNode]:
        """Chain from the node up to its root (node first)."""
        out, seen = [], set()
        while key and key not in seen and key in self.nodes:
            seen.add(key)
            out.append(self.nodes[key])
            key = self.nodes[key].parent_key
        return out

    def descendants(self, key: str) -> list[ProcNode]:
        out, stack = [], list(self.nodes[key].child_keys)
        while stack:
            k = stack.pop()
            out.append(self.nodes[k])
            stack.extend(self.nodes[k].child_keys)
        return out

    def render(self) -> str:
        lines: list[str] = []

        def walk(k: str, depth: int) -> None:
            n = self.nodes[k]
            tag = "" if n.observed else " [parent inferred]"
            lines.append(f"{'  ' * depth}- {n.name} (pid {n.pid}){tag}" + (f"  `{n.command_line[:100]}`" if n.command_line else ""))
            for c in n.child_keys:
                walk(c, depth + 1)

        for r in self.roots:
            walk(r, 0)
        return "\n".join(lines)


def build_process_tree(events: list[NormalizedEvent]) -> ProcessTree:
    """Link process-creation events by (host, parent pid) choosing the latest earlier instance (PID-reuse safe)."""
    tree = ProcessTree()
    by_hostpid: dict[tuple, list[str]] = {}
    creations = sorted((e for e in events if e.category in _CREATE and e.process_id is not None),
                       key=lambda e: (e.timestamp is None, e.timestamp, e.event_uid))
    for i, e in enumerate(creations):
        key = f"{e.hostname}|{e.process_id}|{i}"
        tree.nodes[key] = ProcNode(key=key, host=e.hostname, pid=e.process_id, name=base_name(e.process_name) or "?",
                                   image=e.process_name, command_line=e.command_line, user=e.username,
                                   start=e.timestamp, event_uids=[e.event_uid])
        by_hostpid.setdefault((e.hostname, e.process_id), []).append(key)
    stub_n = 0
    for key in list(tree.nodes):
        n = tree.nodes[key]
        ev = next(x for x in creations if x.event_uid == n.event_uids[0])
        if ev.parent_process_id is None:
            continue
        cands = [k for k in by_hostpid.get((n.host, ev.parent_process_id), [])
                 if k != key and (tree.nodes[k].start is None or n.start is None or tree.nodes[k].start <= n.start)]
        if cands:
            pk = cands[-1]
        else:  # parent never seen being created: add explicit inferred stub
            stub_n += 1
            pk = f"{n.host}|{ev.parent_process_id}|stub{stub_n}"
            tree.nodes[pk] = ProcNode(key=pk, host=n.host, pid=ev.parent_process_id, name=base_name(ev.parent_process) or "?",
                                      image=ev.parent_process, observed=False)
        n.parent_key = pk
        tree.nodes[pk].child_keys.append(key)
    tree.roots = [k for k, v in tree.nodes.items() if v.parent_key is None]
    return tree


_ENC = re.compile(r"(?i)(?:^|\s)-(?:e|ec|en|enc|enco\w*)\s+([A-Za-z0-9+/=]{16,})")


def decode_encoded_command(cmd: str) -> Optional[str]:
    """Decode a PowerShell -EncodedCommand payload to TEXT for analysis only. Never executed."""
    m = _ENC.search(cmd or "")
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4), validate=False)
        txt = raw.decode("utf-16-le")
        return txt if txt.isprintable() or "\n" in txt else None
    except Exception:
        return None


class CommandFeatures(BaseModel):
    encoded_command: bool = False
    decoded_text: Optional[str] = None
    hidden_window: bool = False
    no_profile: bool = False
    exec_policy_bypass: bool = False
    download_cradle: bool = False
    lolbin: Optional[str] = None
    persistence_task: bool = False
    urls: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)  # human-readable, deterministic


def command_features(cmd: Optional[str]) -> CommandFeatures:
    f = CommandFeatures()
    if not cmd:
        return f
    low = cmd.lower()
    f.decoded_text = decode_encoded_command(cmd)
    f.encoded_command = bool(_ENC.search(cmd))
    f.hidden_window = bool(re.search(r"-w(?:indowstyle)?\s+hidden|-win\s+hidden", low))
    f.no_profile = bool(re.search(r"-nop(?:rofile)?\b", low))
    f.exec_policy_bypass = bool(re.search(r"-ex(?:ecutionpolicy)?\s+bypass|-ep\s+bypass", low))
    scan = low + " " + (f.decoded_text or "").lower()
    f.download_cradle = bool(re.search(r"downloadstring|downloadfile|invoke-webrequest|iwr\b|iex\b|invoke-expression|net\.webclient|start-bitstransfer", scan))
    f.urls = re.findall(r"https?://[^\s'\"<>]+", cmd + " " + (f.decoded_text or ""))
    f.ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", " ".join(f.urls))))
    f.persistence_task = "schtasks" in low and "/create" in low
    for b in LOLBINS:
        if re.search(rf"(?:^|[\\/\s\"']){re.escape(b[:-4])}(?:\.exe)?(?:\s|$|\")", low):
            f.lolbin = b
            break
    if f.encoded_command: f.reasons.append("encoded PowerShell command")
    if f.hidden_window: f.reasons.append("hidden window style")
    if f.exec_policy_bypass: f.reasons.append("execution policy bypass")
    if f.download_cradle: f.reasons.append("download/execute cradle pattern")
    if f.persistence_task: f.reasons.append("scheduled task creation command")
    return f


def suspicious_lineage(tree: ProcessTree) -> list[dict]:
    """Deterministic parent->child anomalies: Office spawning shells, shells spawned by shells with risky flags."""
    out = []
    for n in tree.nodes.values():
        p = tree.nodes.get(n.parent_key) if n.parent_key else None
        if not p:
            continue
        reasons = []
        if p.name in OFFICE and n.name in SHELLS:
            reasons.append(f"Office application {p.name} spawned {n.name}")
        feats = command_features(n.command_line)
        if n.name in {"powershell.exe", "pwsh.exe"} and feats.reasons:
            reasons += feats.reasons
        if reasons:
            out.append({"node": n.key, "parent": p.key, "event_uids": n.event_uids, "reasons": reasons})
    return out
