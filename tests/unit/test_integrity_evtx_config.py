import json
import os
from pathlib import Path

import pytest

from aegis import config
from aegis.database import repository as repo
from aegis.database.database import connect
from aegis.security.log_parser import ParseError, evtx_xml_to_record, read_records
from aegis.security.normalization import normalize, parse_timestamp

EVTX_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID>
<TimeCreated SystemTime="2025-03-10T09:00:00.123456Z"/><Channel>Security</Channel><Computer>WS01</Computer></System>
<EventData><Data Name="SubjectUserName">alice</Data><Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
<Data Name="NewProcessId">0x1f4</Data><Data Name="ProcessId">0x100</Data><Data Name="CommandLine">cmd /c whoami</Data>
<Data Name="ParentProcessName">C:\\Windows\\explorer.exe</Data></EventData></Event>"""


# ---------- EVTX ----------
def test_evtx_xml_conversion_and_4688_pid_semantics():
    rec = evtx_xml_to_record(EVTX_XML)
    e = normalize(rec, "d", 1, "r")
    assert e.event_id == 4688 and e.category == "process_creation" and e.hostname == "ws01"
    assert e.process_id == 0x1F4          # NewProcessId
    assert e.parent_process_id == 0x100   # creator pid from ProcessId
    assert e.command_line == "cmd /c whoami"


def test_evtx_bad_file_reports_error_not_crash(tmp_path):
    p = tmp_path / "bad.evtx"
    p.write_bytes(b"not an evtx file")
    out = list(read_records(p))
    assert len(out) == 1 and out[0][1] is None and "evtx" in out[0][2].lower()


def test_evtx_real_system_log_if_readable():
    """Parse a real Windows log if one is readable (read-only); otherwise skipped."""
    pytest.importorskip("Evtx")
    p = Path(r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Kernel-PnP%4Configuration.evtx")
    try:
        p.open("rb").close()
    except OSError:
        pytest.skip("system evtx not readable")
    recs = []
    for _, rec, err in read_records(p):
        if rec:
            recs.append(rec)
        if len(recs) >= 20:
            break
    assert recs and all("EventID" in r for r in recs)


def test_unsupported_extension(tmp_path):
    p = tmp_path / "x.xyz"
    p.write_text("a")
    with pytest.raises(ParseError):
        list(read_records(p))


# ---------- timestamps / integrity ----------
def test_non_utc_offset_converted_to_utc():
    d = parse_timestamp("2025-03-10T12:00:00+03:00")
    assert d.hour == 9 and d.utcoffset().total_seconds() == 0


def test_raw_preserved_and_traceable(tmp_path):
    p = tmp_path / "e.jsonl"
    recs = [{"EventID": 4625, "Computer": "H", "IpAddress": "9.9.9.9", "Extra": {"nested": [1, 2]}, "zzz": "é"},
            {"EventID": 1, "Image": "a.exe", "ProcessId": 1}]
    p.write_text("\n".join(json.dumps(r) for r in recs), encoding="utf-8")
    con = connect(":memory:")
    repo.ingest_file(con, p, "t")
    for i, r in enumerate(recs, 1):
        assert repo.get_raw(con, f"t:{i}") == r  # byte-for-byte semantic equality
        ev = repo.get_event(con, f"t:{i}")
        assert ev.record_ref.startswith("raw_events:")
    assert repo.verify_integrity(con)["ok"]


def test_conflicting_reingest_keeps_original(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"EventID": 4624, "TargetUserName": "alice"}) + "\n")
    con = connect(":memory:")
    repo.ingest_file(con, p, "t")
    p.write_text(json.dumps({"EventID": 4624, "TargetUserName": "MALLORY"}) + "\n")
    r = repo.ingest_file(con, p, "t")
    assert r["conflicts"] == 1
    assert repo.get_raw(con, "t:1")["TargetUserName"] == "alice"
    assert repo.get_event(con, "t:1").username == "alice"


def test_tamper_detected_by_verify(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps({"EventID": 1}) + "\n")
    con = connect(":memory:")
    repo.ingest_file(con, p, "t")
    con.execute("UPDATE raw_events SET raw_json='{\"EventID\": 2}'")
    v = repo.verify_integrity(con)
    assert not v["ok"] and len(v["hash_mismatches"]) == 1


def test_errors_not_duplicated_on_reingest(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("{bad\n")
    con = connect(":memory:")
    repo.ingest_file(con, p, "t")
    repo.ingest_file(con, p, "t")
    assert con.execute("SELECT COUNT(*) FROM ingest_errors").fetchone()[0] == 1


def test_sql_injection_like_values_are_parameterized():
    con = connect(":memory:")
    con.execute("INSERT INTO datasets(name) VALUES ('d')")
    assert repo.query_events(con, "d'; DROP TABLE events;--", username="x' OR '1'='1") == []
    assert con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


# ---------- storage configuration ----------
def test_paths_under_project_root_on_e(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_ROOT", str(tmp_path))
    monkeypatch.delenv("AEGIS_DB", raising=False)
    s = config.get_settings()
    assert s.db_path == tmp_path / "database" / "aegis.db"
    assert s.qdrant_dir == tmp_path / "database" / "qdrant"
    s.ensure_dirs()
    assert s.reports_dir.is_dir() and s.logs_dir.is_dir()


def test_default_root_is_project_dir_on_e():
    s = config.get_settings()
    if "AEGIS_ROOT" not in os.environ:
        assert str(s.root).upper().startswith("E:\\AI\\AEGIS") or s.root.name == "AEGIS"


def test_storage_health_reports_drives_and_env(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODELS", r"E:\AI\Models\Ollama")
    monkeypatch.setenv("HF_HOME", r"C:\bad\hf")
    h = config.storage_health()
    assert set(h["env"]) == {"OLLAMA_MODELS", "HF_HOME", "PIP_CACHE_DIR", "TORCH_HOME"}
    assert h["env"]["OLLAMA_MODELS"]["on_E"] is True and h["env"]["HF_HOME"]["on_E"] is False
    assert any(v is None or v["free_gb"] >= 0 for v in h["drives"].values())


def test_low_c_space_warning(monkeypatch):
    import shutil
    from collections import namedtuple
    U = namedtuple("U", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda d: U(100 * 2**30, 98 * 2**30, 2 * 2**30))
    assert config.storage_health()["warnings"]
