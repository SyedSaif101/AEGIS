import json

from aegis.database.database import connect
from aegis.database import repository as repo
from aegis.security.log_parser import read_records
from aegis.security.normalization import normalize, parse_timestamp
from aegis.security.synthetic import write_synthetic


def test_normalize_sysmon_process():
    raw = {"EventID": 1, "UtcTime": "2025-03-10T09:00:00.000Z", "Computer": "WS02", "User": "CORP\\dave",
           "Image": "C:\\x\\powershell.exe", "ProcessId": "5244", "ParentImage": "cmd.exe", "ParentProcessId": 5200,
           "CommandLine": "powershell -enc AAA", "Weird": "kept"}
    e = normalize(raw, "d", 1, "raw_events:1")
    assert e.category == "process_creation" and e.hostname == "ws02" and e.process_id == 5244
    assert e.parent_process_id == 5200 and e.timestamp.year == 2025 and e.metadata["Weird"] == "kept"


def test_missing_fields_safe():
    e = normalize({"foo": "bar"}, "d", 1, "r")
    assert e.event_id is None and e.timestamp is None and e.metadata == {"foo": "bar"}


def test_timestamp_formats():
    assert parse_timestamp("2025-03-10 09:00:00").hour == 9
    assert parse_timestamp(1741597200).year == 2025
    assert parse_timestamp("garbage") is None


def test_ingest_roundtrip_and_raw_preserved(tmp_path):
    truth = write_synthetic(tmp_path / "syn", tmp_path / "man")
    con = connect(":memory:")
    res = repo.ingest_file(con, tmp_path / "syn" / "encoded_powershell_download.jsonl", "ps")
    assert res["ingested"] == truth["encoded_powershell_download"]["n_events"] and res["errors"] == 0
    evs = repo.query_events(con, "ps", category="process_creation")
    assert len(evs) == 3
    raw = repo.get_raw(con, evs[0].event_uid)
    assert raw["Image"].endswith("WINWORD.EXE")  # original preserved untouched
    assert repo.query_events(con, "ps", ip="203.0.113.50")[0].dest_port == 80


def test_labels_not_in_event_files(tmp_path):
    write_synthetic(tmp_path / "syn", tmp_path / "man")
    for f in (tmp_path / "syn").glob("*.jsonl"):
        txt = f.read_text()
        assert "malicious" not in txt and '"label"' not in txt


def test_ingest_idempotent_and_errors(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text('{"EventID": 4624}\nnot json\n[1,2]\n')
    con = connect(":memory:")
    r1 = repo.ingest_file(con, p, "bad")
    r2 = repo.ingest_file(con, p, "bad")
    assert r1["ingested"] == 1 and r1["errors"] == 2
    assert repo.count_events(con, "bad") == 1 and r2["ingested"] == 0


def test_csv_ingest(tmp_path):
    p = tmp_path / "e.csv"
    p.write_text("EventID,Computer,TargetUserName,IpAddress\n4625,H1,root,1.2.3.4\n")
    con = connect(":memory:")
    repo.ingest_file(con, p, "csv")
    e = repo.query_events(con, "csv")[0]
    assert e.category == "auth_failure" and e.source_ip == "1.2.3.4"
