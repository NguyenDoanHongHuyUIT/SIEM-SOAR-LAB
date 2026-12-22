"""Accounting checks. Synthetic messages are not field observations."""
import json
from collections import Counter
from datetime import UTC, datetime

import pytest

from evaluation.monitoring import auth
from evaluation.monitoring import auth_probe as probe

START = datetime(2026, 12, 22, tzinfo=UTC).timestamp()
SALT = "fixture"


def audit(kind, at, uid=1002, session=7, success=True):
    header = f"type={kind} msg=audit({int(START + at)}.123:{at}): "
    if kind == "USER_LOGIN":
        result = "success" if success else "failed"
        return header + f"""pid=1 uid=0 auid={uid} ses={session} msg='op=login exe="/usr/sbin/sshd" res={result}'"""
    return header + f'arch=test success=yes auid={uid} uid=0 gid=0 ses={session} exe="/usr/bin/sudo" key="fixture"'


def test_sudo_requires_prior_login_same_session_and_uid():
    lines = [audit("USER_LOGIN", 1), audit("SYSCALL", 2), audit("SYSCALL", 3, session=8),
             audit("SYSCALL", 4, uid=1003), audit("SYSCALL", 5, uid=4294967295), audit("USER_LOGIN", 6),
             audit("SYSCALL", 7), audit("USER_LOGIN", 8, session=8, success=False), audit("SYSCALL", 9, session=8)]
    rows, counts = probe.audit_rows(reversed(lines), START, START + 10, SALT)
    assert counts["sudo_after_one_matching_login"] == 1
    assert counts["missing_login_uid_or_session"] == 1
    assert counts["ssh_login_with_session"] == 2
    assert len(rows) == 9
    assert not probe.audit_rows([lines[0]], START + 2, START + 10, SALT)[0]
    assert not probe.audit_rows([lines[0]], START, START + 1.123, SALT)[0]


def test_exact_lines_only_and_routing(monkeypatch):
    lines = ["Dec 22 00:00:01 instance sshd[11]: private",
             "2026-12-22T00:00:02+00:00 instance sudo: private",
             "Dec 22 00:00:03 instance sudo: another"]
    source = probe.auth_rows(lines, START, START + 4, SALT)
    assert [s[0] for s in source] == ["sshd", "sudo", "sudo"]
    assert "private" not in json.dumps(source)
    alert = {"agent": {"name": "sensor"}, "location": probe.AUTH, "timestamp": "2026-12-22T00:00:02.000+0000",
             "predecoder": {"program_name": "sshd"}, "rule": {"groups": ["sshd"]}, "id": "1", "full_log": lines[0]}
    events = [alert, dict(alert, agent={"name": "other"}), dict(alert, id="2", full_log=lines[1],
              rule={"groups": ["siemsoar_active"]}), dict(alert, id="3", full_log=lines[2])]
    monkeypatch.setattr(probe, "_tail", lambda *_: map(json.dumps, events))
    monkeypatch.setattr(probe, "_clock", lambda: {})
    manager = probe.manager("sensor", START, START + 5, SALT)
    assert "private" not in json.dumps(manager) and manager["observed"] == 3
    case = {"resource_id": "sensor", "origin": {"source": "wazuh", "delivery_id": "2"}}
    report = auth.compare({"rows": source}, manager, auth._receipts([case], "sensor", SALT))
    assert report["manager_to_case"] == {"one_receipt": 1, "outside_forwarding_groups": 2}
    assert report["sensor_to_manager"]["sudo"]["negative_timestamp_delta"] == 1
    assert report["nonnegative_timestamp_delta_seconds"]["n"] == 2
    repeated = auth.compare({"rows": source * 2}, manager, Counter())
    assert repeated["sensor_to_manager"]["sshd"] == {"ambiguous": 2}
    assert repeated["manager_to_case"]["no_receipt_observed"] == 1
    assert repeated["nonnegative_timestamp_delta_seconds"]["n"] == 0


def test_missing_and_duplicate_collector_entries_not_zero_loss():
    row = {"location": probe.AUTH, "events": 8, "targets": [{"name": "agent", "drops": 2}]}
    files = [row]
    state = {"global": {"files": files}}
    assert probe.counters(state)[probe.AUTH] == {"events": 8, "drops": 2, "entries": 1}
    assert probe.counters(state)[probe.AUDIT]["drops"] is None
    files.append(row)
    assert probe.counters(state)[probe.AUTH]["events"] is None


@pytest.mark.parametrize("minutes", [0, -1, True, 1441])
def test_bad_window_stops_before_ssm(minutes):
    with pytest.raises(ValueError):
        auth.collect(minutes)


def test_journal_projection_is_private_and_matches_only_same_program(monkeypatch):
    item = {"_COMM": "sudo", "__REALTIME_TIMESTAMP": str(int(START + 1) * 1_000_000), "MESSAGE": "private"}
    rows, issues = probe.journal_rows([json.dumps(item), "bad"], START, START + 2, SALT)
    assert issues == {"missing_login_uid_or_session": 1, "invalid_record": 1}
    assert "private" not in json.dumps(rows)
    alert = {"agent": {"name": "sensor"}, "location": "journald", "timestamp": "2026-12-22T00:00:02.000+0000",
             "predecoder": {"program_name": "sudo"}, "rule": {"groups": ["sudo"]}, "id": "1",
             "full_log": "Dec 22 00:00:01 host sudo[113]:    private"}
    other = dict(alert, full_log="Dec 22 00:00:01 host sshd[113]: private")
    monkeypatch.setattr(probe, "_tail", lambda *_: map(json.dumps, [alert, other]))
    monkeypatch.setattr(probe, "_clock", lambda: {})
    manager = probe.manager("sensor", START, START + 5, SALT)
    assert manager["counts"]["unsupported_journal_format"] == 1
    assert auth.compare({"rows": rows}, manager, Counter())["sensor_to_manager"] == {"journal_sudo": {"matched": 1}}


def test_limited_rows_do_not_create_false_unique_matches():
    assert auth.compare({"truncated": True}, {}, Counter()) == {"state": "row_limit_exceeded"}


def test_enriched_login_uses_raw_fields():
    lines = [audit("USER_LOGIN", 1) + "\x1dAUID=fixture", audit("SYSCALL", 2)]
    _, counts = probe.audit_rows(lines, START, START + 3, SALT)
    assert counts["sudo_after_one_matching_login"] == 1
