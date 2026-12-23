"""Synthetic regression checks. Neither detections nor estimates of field accuracy."""
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from siemsoar import aws
from siemsoar.analysis import triage
from siemsoar.decision import playbooks
from siemsoar.detection.entities import fingerprint
from siemsoar.util import iso

from tests.unit.test_correlation import _events, _ingest


def _subject(store):
    finding, host, network = _events()
    account = store.table.table_arn.split(":")[4]
    for event in (host, network):
        event.update(account=account, region=aws.region())
    network["detail"]["agent"]["name"] = host["detail"]["agent"]["name"]
    current, prior = _ingest(store, host, network)
    end = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)
    current.update(dry_run=False, event_time=iso(end), created_at=iso(end + timedelta(seconds=1)))
    prior.update(dry_run=False, event_time=iso(end - timedelta(minutes=2)), created_at=iso(end - timedelta(minutes=1)))
    store.table.put_item(Item=prior)
    return current, prior, end, account


def _client(monkeypatch, result):
    original = aws.fast_client
    trail = Mock()
    trail.lookup_events.return_value = result
    monkeypatch.setattr(aws, "fast_client", lambda name: trail if name == "cloudtrail" else original(name))
    return trail


def test_exact_entity_peer_and_filtered_cloudtrail(store, monkeypatch):
    current, prior, end, account = _subject(store)
    raw = {"awsRegion": aws.region(), "recipientAccountId": account, "eventID": "evt",
           "userIdentity": {"type": "IAMUser", "principalId": "fixture-only", "accountId": account}}
    event = {"EventTime": end, "EventName": "StartInstances", "EventId": "evt",
             "Resources": [{"ResourceName": current["resource_id"], "ResourceType": "AWS::EC2::Instance"}],
             "CloudTrailEvent": json.dumps(raw)}
    other = dict(event, CloudTrailEvent=json.dumps(dict(raw, recipientAccountId="000000000000")))
    client = _client(monkeypatch, {"Events": [event, other, dict(event, Resources=[])], "NextToken": "secret"})
    result = triage.analyze(store.table, current)
    assert result["recommendation"] == "verify_sources"
    assert result["observations"] == {"other_source_rows": 1, "shared_peer_rows": 1,
                                      "incomplete_sources": ["cloudtrail"]}
    assert result["necessity"] == "unassessed"
    assert triage.replay(result, "wazuh") == "match"
    assert triage.replay(dict(result, recommendation="review_only"), "wazuh") == "mismatch"
    assert triage.replay(dict(result, policy_sha256="other"), "wazuh") == "different_revision"
    row, = result["history"]["rows"]
    assert row["case_id"] == prior["case_id"] and row["source"] == "suricata" and row["same_peer"]
    assert result["cloudtrail"]["state"] == "partial"
    entry, = result["cloudtrail"]["rows"]
    assert entry["actor_hash"] == fingerprint("principal", account, "fixture-only")
    assert "fixture-only" not in json.dumps(result) and "secret" not in json.dumps(result)
    assert client.lookup_events.call_args.kwargs["LookupAttributes"][0]["AttributeKey"] == "ResourceName"
    current["decision_trace"] = {"triage": result}
    before = playbooks.review_key(current)
    entry["event_name"] = "changed"
    assert before != playbooks.review_key(current)


def test_unknown_and_unrelated_history_never_promote_action(store, monkeypatch):
    current, prior, end, _ = _subject(store)
    client = _client(monkeypatch, {"Events": []})
    client.lookup_events.side_effect = TimeoutError()
    for field, value in [("sample", True), ("dry_run", True), ("run_id", "fixture"),
                         ("event_time", iso(end + timedelta(seconds=1))),
                         ("event_time", iso(end - timedelta(minutes=61)))]:
        store.table.put_item(Item={**prior, field: value})
        result = triage.analyze(store.table, current)
        assert result["recommendation"] == "verify_sources"
        assert result["history"]["rows"] == [] and result["cloudtrail"]["state"] == "unavailable"
    foreign = deepcopy(prior)
    foreign["origin"]["entity"]["entity_hash"] = "0" * 64
    store.table.put_item(Item=foreign)
    assert not triage.analyze(store.table, current)["history"]["rows"]
    client.reset_mock()
    for field in ("sample", "dry_run", "run_id"):
        assert triage.analyze(store.table, {**current, field: True})["history"]["state"] == "not_queried"
    client.lookup_events.assert_not_called()


@pytest.mark.parametrize("source,peer,count", [("wazuh", True, 0), ("suricata", False, 0), ("guardduty", True, 1)])
def test_peer_is_an_observation_only(source, peer, count):
    history = {"rows": [{"source": source, "same_peer": peer}], "state": "read"}
    for state in ("read", "partial", "unavailable", "outside_retention"):
        result = triage._context(history, {"rows": [], "state": state}, "wazuh")
        assert result["observations"]["shared_peer_rows"] == count
        assert result["recommendation"] == ("review_only" if state == "read" else "verify_sources")


def test_replay_context_integrity(store, monkeypatch):
    case, _, _, _ = _subject(store)
    _client(monkeypatch, {"Events": []})
    result = triage.analyze(store.table, case)
    for change in ("count", "state", "time", "duplicate"):
        altered = deepcopy(result)
        history = altered["history"]
        if change == "count":
            altered["observations"]["shared_peer_rows"] = 0
        elif change == "state":
            history["state"] = "unknown"
        elif change == "time":
            history["rows"][0]["event_time"] = "2000-01-01T00:00:00Z"
        else:
            history["rows"] *= 2
        assert triage.replay(altered, "wazuh") == "mismatch"


def test_reviewed_policy_bundle():
    from siemsoar.decision import review
    from siemsoar.decision.policy import policy_digest

    from evaluation import ROOT

    contract = json.loads((ROOT / "lab/policy-contract.json").read_bytes())
    assert contract["revision"] >= 1 and contract["purpose"] and contract["validation"]
    assert contract["policy_sha256"] == policy_digest()
    assert contract["triage_sha256"] == triage.DIGEST
    assert contract["review_logic_sha256"] == review.LOGIC
    assert contract["logic_sha256"] == triage.LOGIC
    assert contract["workflow_sha256"] == playbooks.revision()


def test_history_windows_do_not_overlap_or_promote_old_activity(store, monkeypatch):
    case, prior, _, _ = _subject(store)
    _client(monkeypatch, {"Events": []})
    end = triage._time(case["event_time"]) - timedelta(minutes=triage.RULE["lookback_minutes"])
    start = end - timedelta(days=triage.RULE["history_days"])
    for when in (start, end - timedelta(milliseconds=1)):
        store.table.put_item(Item=dict(prior, created_at=iso(when), event_time=iso(when)))
        result = triage.analyze(store.table, case)
        assert result["recommendation"] == "review_only"
        assert not result["history"]["rows"]
        baseline = result["baseline"]
        assert baseline["source_counts"] == {"suricata": 1}
        assert baseline["same_rule"] == 0 and baseline["days_observed"] == 1
        assert baseline["anomaly"] == "unassessed"
        assert triage.replay(result, "wazuh") == "match"
        baseline["days_observed"] = 9
        assert triage.replay(result, "wazuh") == "mismatch"
    store.table.put_item(Item=dict(prior, created_at=iso(end), event_time=iso(end)))
    result = triage.analyze(store.table, case)
    assert len(result["history"]["rows"]) == 1 and not result["baseline"]["rows"]
    assert result["recommendation"] == "review_only"


def test_quality_refuses_incomplete_metadata_before_lookup(store, monkeypatch):
    case, _, _, _ = _subject(store)
    client = Mock(side_effect=AssertionError("no lookup"))
    monkeypatch.setattr(aws, "fast_client", client)
    for change, reason in [
        ({"origin": {}}, "missing_entity"), ({"dry_run": None}, "unknown_mode"),
        ({"rule_id": "other"}, "rule_mismatch"), ({"event_time": "bad"}, "invalid_time"),
        ({"resource_id": "i-00000000"}, "subject_mismatch"), ({"sample": True}, "sample"),
        ({"dry_run": True}, "dry_run"), ({"run_id": "fixture"}, "trial"),
    ]:
        result = triage.analyze(store.table, {**case, **change})
        assert result["input_quality"] == reason
        assert result["baseline"]["state"] == "not_queried"
        assert triage.replay(result, "wazuh") == "match"
    client.assert_not_called()


def test_partial_and_unavailable_baselines(store, monkeypatch):
    case, _, _, _ = _subject(store)
    ddb = Mock()
    trail = Mock()
    trail.lookup_events.return_value = {"Events": []}
    monkeypatch.setattr(aws, "fast_client", lambda name: ddb if name == "dynamodb" else trail)
    empty = {"Items": []}
    ddb.query.side_effect = [empty, dict(empty, LastEvaluatedKey={"case_id": "extra"}), empty, TimeoutError()]
    for state in ("partial", "unavailable"):
        result = triage.analyze(store.table, case)
        assert result["baseline"]["state"] == state
        assert result["baseline"]["anomaly"] == "unassessed"
        assert (state == "partial") == ("days_observed" in result["baseline"])
        assert triage.replay(result, "wazuh") == "match"
