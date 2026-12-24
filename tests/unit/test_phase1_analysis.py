from datetime import timedelta

import pytest

from aegis.database import repository as repo
from aegis.database.database import connect
from aegis.security.event_correlator import (correlate_all, correlate_authentication, correlate_process_network,
                                             group_by_entity)
from aegis.security.process_analysis import (build_process_tree, command_features, decode_encoded_command,
                                             suspicious_lineage)
from aegis.security.synthetic import scenarios, write_synthetic
from aegis.security.timeline import build_timeline, render_markdown


@pytest.fixture
def con(tmp_path):
    write_synthetic(tmp_path / "syn", tmp_path / "man")
    c = connect(":memory:")
    for f in sorted((tmp_path / "syn").glob("*.jsonl")):
        repo.ingest_file(c, f, f.stem)
    return c


def evs(con, name):
    return repo.query_events(con, name)


# ---------- process tree ----------
def test_process_tree_office_chain(con):
    tree = build_process_tree(evs(con, "encoded_powershell_download"))
    ps = next(n for n in tree.nodes.values() if n.name == "powershell.exe")
    chain = [n.name for n in tree.ancestry(ps.key)]
    assert chain == ["powershell.exe", "cmd.exe", "winword.exe", "explorer.exe"]
    assert not tree.nodes[tree.ancestry(ps.key)[-1].key].observed  # explorer never seen creating itself
    assert "winword.exe" in tree.render()


def test_suspicious_lineage_flags_office_shell(con):
    tree = build_process_tree(evs(con, "encoded_powershell_download"))
    reasons = " ".join(r for x in suspicious_lineage(tree) for r in x["reasons"])
    assert "Office application winword.exe spawned cmd.exe" in reasons
    assert "encoded PowerShell command" in reasons


def test_pid_reuse_creates_distinct_nodes(con):
    from aegis.security.schemas import NormalizedEvent as E
    from datetime import datetime, timezone
    t = lambda m: datetime(2025, 1, 1, 0, m, tzinfo=timezone.utc)
    mk = lambda uid, m, pid, ppid, name: E(event_uid=uid, dataset="d", record_ref="r", timestamp=t(m), hostname="h",
                                          category="process_creation", process_id=pid, parent_process_id=ppid,
                                          process_name=name, parent_process="p.exe")
    tree = build_process_tree([mk("a", 0, 10, 1, "a.exe"), mk("b", 5, 10, 1, "b.exe"), mk("c", 6, 99, 10, "c.exe")])
    c = next(n for n in tree.nodes.values() if n.name == "c.exe")
    assert tree.nodes[c.parent_key].name == "b.exe"  # latest earlier instance of pid 10


def test_process_tree_cycle_safe():
    from aegis.security.process_analysis import ProcessTree, ProcNode
    t = ProcessTree(nodes={"a": ProcNode(key="a", host="h", pid=1, name="a", parent_key="b"),
                           "b": ProcNode(key="b", host="h", pid=2, name="b", parent_key="a")})
    assert len(t.ancestry("a")) == 2  # terminates


# ---------- command features ----------
def test_decode_encoded_command_text_only():
    import base64
    enc = base64.b64encode("Write-Host hi".encode("utf-16-le")).decode()
    assert decode_encoded_command(f"powershell -enc {enc}") == "Write-Host hi"
    assert decode_encoded_command("powershell -File x.ps1") is None


def test_command_features_download_cradle(con):
    e = next(x for x in evs(con, "encoded_powershell_download") if x.process_name.endswith("powershell.exe"))
    f = command_features(e.command_line)
    assert f.encoded_command and f.hidden_window and f.no_profile and f.download_cradle
    assert "203.0.113.50" in f.ips


def test_command_features_benign():
    f = command_features("powershell.exe -ExecutionPolicy RemoteSigned -File C:\\IT\\inventory.ps1")
    assert not f.reasons and not f.encoded_command


def test_command_features_empty():
    assert command_features(None).reasons == []


# ---------- correlation ----------
def test_bruteforce_and_success(con):
    cs = correlate_authentication(evs(con, "bruteforce_then_success"))
    kinds = {c.kind for c in cs}
    assert kinds == {"bruteforce", "success_after_failures"}
    bf = next(c for c in cs if c.kind == "bruteforce")
    assert len(bf.event_uids) == 25 and bf.entities["source_ip"] == "198.51.100.77" and "T1110" in bf.attack_hints


def test_benign_auth_no_correlation(con):
    assert correlate_authentication(evs(con, "benign_auth")) == []


def test_failures_outside_window_not_correlated(con):
    from aegis.security.schemas import NormalizedEvent as E
    from datetime import datetime, timezone
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    fl = [E(event_uid=f"f{i}", dataset="d", record_ref="r", timestamp=base + timedelta(hours=i), hostname="h",
            category="auth_failure", source_ip="1.1.1.1") for i in range(8)]
    assert correlate_authentication(fl) == []  # slow & spread out: below threshold per window


def test_process_network_correlation(con):
    cs = correlate_process_network(evs(con, "encoded_powershell_download"))
    assert len(cs) == 1 and cs[0].entities["dest_ip"] == "203.0.113.50" and len(cs[0].event_uids) == 2


def test_multi_stage_all_kinds(con):
    kinds = {c.kind for c in correlate_all(evs(con, "multi_stage_attack"))}
    assert {"bruteforce", "success_after_failures", "encoded_powershell", "persistence_task", "process_network"} <= kinds


def test_persistence_and_account_scenarios(con):
    assert "persistence_task" in {c.kind for c in correlate_all(evs(con, "persistence_scheduled_task"))}
    assert "account_change" in {c.kind for c in correlate_all(evs(con, "privesc_new_admin"))}


def test_correlation_evidence_exists_in_db(con):
    """Every cited event_uid must resolve to a stored event (traceability)."""
    for name in scenarios():
        for c in correlate_all(evs(con, name)):
            for uid in c.event_uids:
                assert repo.get_event(con, uid) is not None and repo.get_raw(con, uid) is not None


def test_group_by_entity(con):
    idx = group_by_entity(evs(con, "bruteforce_then_success"))
    assert len(idx["ip:198.51.100.77"]) == 26 and "host:srv01" in idx


# ---------- timeline ----------
def test_timeline_sorted_and_annotated(con):
    events = evs(con, "multi_stage_attack")
    tl = build_timeline(events, correlate_all(events))
    ts = [t.timestamp for t in tl]
    assert ts == sorted(ts)
    assert any("encoded_powershell" in t.annotations for t in tl)
    assert all(t.event_uid.startswith("multi_stage_attack:") for t in tl)
    md = render_markdown(tl)
    assert md.count("\n") == len(tl) + 1


def test_timeline_window_and_missing_timestamps():
    from aegis.security.schemas import NormalizedEvent as E
    from datetime import datetime, timezone
    a = E(event_uid="a", dataset="d", record_ref="r", timestamp=datetime(2025, 1, 1, tzinfo=timezone.utc))
    n = E(event_uid="n", dataset="d", record_ref="r")
    assert [t.event_uid for t in build_timeline([n, a])] == ["a", "n"]  # undated last
    assert [t.event_uid for t in build_timeline([n, a], start=a.timestamp)] == ["a"]
