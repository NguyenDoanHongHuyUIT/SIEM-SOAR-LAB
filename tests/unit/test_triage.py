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
    assert result["recommendation"] == "investigate_shared_peer"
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


@pytest.mark.parametrize("source,peer,expected", [
    ("wazuh", True, "review_activity"), ("suricata", False, "investigate_related_sources"),
    ("guardduty", True, "investigate_shared_peer")])
def test_advisory_outcomes(source, peer, expected):
    history = {"rows": [{"source": source, "same_peer": peer}], "state": "read"}
    assert triage.recommendation(history, {"rows": [], "state": "read"}, "wazuh") == expected


def test_reviewed_policy_bundle():
    from siemsoar.decision.policy import policy_digest

    from evaluation import ROOT

    contract = json.loads((ROOT / "lab/policy-contract.json").read_bytes())
    assert contract["revision"] >= 1 and contract["purpose"] and contract["validation"]
    assert contract["policy_sha256"] == policy_digest()
    assert contract["triage_sha256"] == triage.DIGEST
    assert contract["logic_sha256"] == triage.LOGIC
    assert contract["workflow_sha256"] == playbooks.revision()
