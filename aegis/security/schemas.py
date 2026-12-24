"""Normalized security event schema. Raw records are always preserved alongside."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class NormalizedEvent(BaseModel):
    event_uid: str  # stable id, "<dataset>:<line>"
    dataset: str
    record_ref: str  # reference to the original raw record
    timestamp: Optional[datetime] = None
    event_id: Optional[int] = None  # Windows / Sysmon event id
    hostname: Optional[str] = None
    username: Optional[str] = None
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    parent_process: Optional[str] = None
    parent_process_id: Optional[int] = None
    command_line: Optional[str] = None
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    provider: Optional[str] = None
    channel: Optional[str] = None
    category: Optional[str] = None  # auth_success, auth_failure, process_creation, ...
    metadata: dict[str, Any] = Field(default_factory=dict)
