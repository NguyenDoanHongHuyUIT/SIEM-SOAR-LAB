"""Session and version checks. No external calls or detection measurements."""
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from siemsoar import aws
from siemsoar.analysis.asset_snapshot import object_key

from evaluation.monitoring import session_refresh as refresh
from evaluation.monitoring.posture import publish
from tests.unit.test_asset_snapshot import report_at
from tests.unit.test_correlation import BUCKET

SUBJECT = "a" * 64


def test_versions_and_concurrent_writes(store, versioned_evidence):
    s3 = aws.client("s3")
    now = datetime.now(UTC)
    first = report_at(now - timedelta(minutes=5))
    second = report_at(now)
    receipt = publish(s3, BUCKET, first, SUBJECT, guard=lambda: None)
    assert receipt["state"] == "published"
    same = publish(s3, BUCKET, first, SUBJECT, guard=lambda: None)
    assert same["state"] == "unchanged" and same["sha256"] == receipt["sha256"]
    assert len(s3.list_object_versions(Bucket=BUCKET, Prefix=object_key(SUBJECT))["Versions"]) == 1

    def concurrent():
        publish(s3, BUCKET, second, SUBJECT, guard=lambda: None)

    with pytest.raises(ClientError) as exc:
        publish(s3, BUCKET, first | {"interval_seconds": 3500}, SUBJECT, guard=concurrent)
    assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 412
    with pytest.raises(ValueError, match="regressed"):
        publish(s3, BUCKET, first, SUBJECT, guard=lambda: None)
    assert len(s3.list_object_versions(Bucket=BUCKET, Prefix=object_key(SUBJECT))["Versions"]) == 2


def test_session_guards(monkeypatch):
    scheduler = Mock()
    monkeypatch.setattr(refresh.aws, "client", lambda _: scheduler)
    nodes = [{"id": role, "role": role, "state": "running"} for role in refresh.ROLES]
    monkeypatch.setattr(refresh.labctl, "instances", lambda: nodes)
    deadline = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
    timer = {"State": "ENABLED", "ScheduleExpressionTimezone": "UTC",
             "ScheduleExpression": deadline.strftime("at(%Y-%m-%dT%H:%M:%S)"),
             "Target": {"Arn": refresh.labctl.STOP_TARGET, "Input": json.dumps({"InstanceIds": refresh.ROLES})}}
    scheduler.get_schedule.return_value = timer
    assert refresh.session() == (refresh.ROLES, deadline)
    nodes[0]["state"] = "pending"
    with pytest.raises(refresh.SessionEnded):
        refresh.session(running=True)
    nodes[0]["state"] = "stopped"
    with pytest.raises(refresh.SessionEnded):
        refresh.session()
    nodes[0]["state"] = "running"
    for change in ({"State": "DISABLED"}, {"ScheduleExpression": "at(2001-01-01T00:00:00)"},
                   {"Target": {**timer["Target"], "Input": '{"InstanceIds":[]}'}}):
        scheduler.get_schedule.return_value = {**timer, **change}
        with pytest.raises(refresh.SessionEnded):
            refresh.session()


def test_refresh_retries_respects_expiry_extension_and_replacement(monkeypatch, capsys):
    now = datetime.now(UTC)
    elapsed = 0
    calls = []

    def sleep(seconds):
        nonlocal elapsed
        elapsed += seconds
        assert elapsed <= 240

    def session(**kwargs):
        deadline = 90 if elapsed < 90 else 300
        return (("a", "b") if elapsed < 240 else ("x", "b")), now + timedelta(seconds=deadline)

    def collect(*, publish_snapshot, include_history, refresh_guard):
        assert publish_snapshot and not include_history
        calls.append(elapsed)
        if not elapsed:
            raise ValueError("private details")
        refresh_guard("a", "b")
        due = now + timedelta(seconds=elapsed + 120)
        return {"interval_seconds": 120, "publication": {"state": "published", "expires_at": due.isoformat(), "sha256": "digest"}}

    clock = Mock()
    clock.now.side_effect = lambda zone: now + timedelta(seconds=elapsed)
    clock.fromisoformat = datetime.fromisoformat
    monkeypatch.setattr(refresh, "datetime", clock)
    monkeypatch.setattr(refresh, "time", Mock(sleep=sleep))
    monkeypatch.setattr(refresh, "session", session)
    monkeypatch.setattr(refresh.posture, "collect", collect)
    health = Mock(side_effect=[RuntimeError("private"), {"partial": True}])
    monkeypatch.setattr(refresh.auth, "collect", health)
    assert refresh.watch() == 0
    assert [c.args for c in health.call_args_list] == [(2,), (2,)]
    assert calls == [0, 60, 180]
    output = capsys.readouterr().out
    assert "private details" not in output and "nodes_changed" in output


def test_timer_disappears_during_collection(monkeypatch):
    check = Mock(side_effect=[(("a", "b"), datetime.now(UTC) + timedelta(hours=1)), refresh.SessionEnded("no_timer")])
    monkeypatch.setattr(refresh, "session", check)

    def collect(**kwargs):
        kwargs["refresh_guard"]("a", "b")
        pytest.fail("publication must stop")

    monkeypatch.setattr(refresh.posture, "collect", collect)
    assert refresh.watch() == 0


def test_rejection_codes_explain_missing_evidence():
    report = report_at(datetime.now(UTC))
    for change, reason in [
        ({"sca": {"usable": False, "predates_boot": True}}, "sca_predates_boot"),
        ({"managed_sha256_matches": False}, "rule_digest_mismatch"),
        ({"sensor": {}}, "inventory_not_ready"),
    ]:
        with pytest.raises(refresh.posture.ObservationRejected, match=reason):
            refresh.posture.projection({**report, **change}, SUBJECT)
