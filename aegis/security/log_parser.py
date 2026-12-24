"""Readers for JSON / JSONL / CSV (and optional EVTX) producing raw record dicts."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterator


class ParseError(Exception):
    pass


def read_records(path: str | Path) -> Iterator[tuple[int, dict | None, str | None]]:
    """Yield (line_no, record, error). Malformed records yield (n, None, msg); parsing never aborts."""
    p = Path(path)
    suf = p.suffix.lower()
    if suf in (".jsonl", ".ndjson"):
        with p.open(encoding="utf-8-sig", errors="replace") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as e:
                    yield n, None, f"invalid JSON: {e}"
                    continue
                yield (n, obj, None) if isinstance(obj, dict) else (n, None, "not a JSON object")
    elif suf == ".json":
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
        except json.JSONDecodeError as e:
            yield 0, None, f"invalid JSON: {e}"
            return
        if isinstance(data, dict):
            data = data.get("events") or data.get("records") or [data]
        for n, obj in enumerate(data, 1):
            yield (n, obj, None) if isinstance(obj, dict) else (n, None, "not a JSON object")
    elif suf == ".csv":
        with p.open(encoding="utf-8-sig", errors="replace", newline="") as f:
            for n, row in enumerate(csv.DictReader(f), 1):
                yield n, {k: v for k, v in row.items() if k is not None}, None
    elif suf == ".evtx":
        yield from _read_evtx(p)
    else:
        raise ParseError(f"unsupported file type: {suf}")


_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def evtx_xml_to_record(xml: str) -> dict:
    """Convert one Windows event XML document into a flat dict (System fields + EventData by name)."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(xml)
    sys_ = root.find("e:System", _NS)
    d = {
        "EventID": int(sys_.find("e:EventID", _NS).text),
        "Channel": sys_.find("e:Channel", _NS).text,
        "Computer": sys_.find("e:Computer", _NS).text,
        "TimeCreated": sys_.find("e:TimeCreated", _NS).get("SystemTime"),
        "Provider": sys_.find("e:Provider", _NS).get("Name"),
    }
    for i, dn in enumerate(root.findall("e:EventData/e:Data", _NS)):
        d[dn.get("Name") or f"Data{i}"] = dn.text
    return d


def _read_evtx(p: Path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError:
        yield 0, None, "python-evtx not installed"
        return
    try:
        with Evtx(str(p)) as log:
            for n, rec in enumerate(log.records(), 1):
                try:
                    yield n, evtx_xml_to_record(rec.xml()), None
                except Exception as e:  # corrupt record: report, continue
                    yield n, None, f"evtx record error: {e}"
    except Exception as e:  # unreadable / not an EVTX file
        yield 0, None, f"evtx file error: {e}"
