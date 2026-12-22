"""Synthetic identity checks. No field attribution or live AWS access."""
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from siemsoar import aws
from siemsoar.analysis import triage
from siemsoar.detection.entities import fingerprint
from siemsoar.util import iso

from evaluation.evidence.correlation import correlate
from evaluation.intel.identity import IdentityReplay, _cloudtrail, _project, coverage, identity_context
from evaluation.intel.investigation import investigate, review_reference
from tests.fixtures.events import guardduty_key
from tests.unit.test_correlation import BUCKET, _events, _ingest
from tests.unit.test_triage import _client
from tools import soarctl


def _reader():
    return IdentityReplay(aws.client("s3"), BUCKET)


def test_verified_login_link_and_dossier_recheck(store, versioned_evidence, tmp_path):
    _, event, _ = _events()
    event["detail"].update(decoder={"name": "auditd"}, data={
        "dstuser": "private-target", "audit": {"auid": "1002", "session": "17", "type": "SYSCALL"}})
    login = deepcopy(event)
    login["detail"].update(id="1759744740.555", timestamp="2026-10-06T09:59:00.000+0000",
                           rule={"id": "900001", "level": 5, "description": "fixture",
                                 "groups": ["authentication_success", "siemsoar_active"]})
    login["detail"]["data"]["audit"]["type"] = "USER_LOGIN"
    case, previous = _ingest(store, event, login)
    cid, other = case["case_id"], previous["case_id"]
    path = tmp_path / "review.json"
    assert soarctl.main(["investigate", cid, "--include-case", other, "--reason", "test", "--verify-bucket",
                         BUCKET, "--max-gap-seconds", "60", "--out", str(path)]) == 0
    report = json.loads(path.read_bytes())
    context = report["identity_context"]
    assert context["authorization"] == "unknown" and context["necessity"] == "unassessed"
    prior, anchor = context["observations"]
    assert prior["session_hash"] == anchor["session_hash"]
    assert "private-target" not in json.dumps(context)
    assert context["prior_login_candidates"]["delivery_hashes"] == [prior["delivery_hash"]]
    reader = _reader()
    cases = [dict(case, dry_run=False), dict(previous, dry_run=False)]
    replay = correlate(cases, verify=reader, include_singletons=True)
    counts = coverage(cases, replay, {prior["delivery_hash"]}, reader)
    assert counts["examined"] == 2 and counts["excluded"] == {"unverified_delivery": 1}
    assert counts["by_source"]["wazuh"]["audit_session"] == 1
    assert prior["actor_hash"] not in json.dumps(counts)
    group, = replay["groups"]
    data = reader.observations[prior["evidence_sha256"], group["entity_hash"]]
    for labels in ([], ["authentication_failed"], ["authentication_success", "authentication_failures"]):
        data["authentication_groups"] = labels
        blocked = identity_context(cases, cid, group, reader, 60)
        assert blocked["prior_login_candidates"]["delivery_hashes"] == []
    data["authentication_groups"] = ["authentication_success"]
    data["session_hash"] = "other"
    assert not identity_context(cases, cid, group, reader, 60)["prior_login_candidates"]["delivery_hashes"]
    short = investigate([case, previous], cid, include=[other], reason="test", verify=_reader(), max_gap_seconds=59)
    assert short["identity_context"]["prior_login_candidates"]["delivery_hashes"] == []

    def related(ids):
        assert ids == {other}
        return [previous]

    review_reference(path, case, identity_replay=_reader(), related=related)
    anchor["actor_hash"] = "changed"
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="identity evidence"):
        review_reference(path, case, identity_replay=_reader(), related=related)
    assert investigate([case], cid)["identity_context"]["state"] == "unverified"
    assert investigate([dict(case, dry_run=True)], cid, verify=_reader())["identity_context"]["state"] == "excluded_mode"


@pytest.mark.parametrize("value", [None, "-1", "unset", 4294967295, "4294967295", False, "01", {}, 1.2])
def test_no_uid_from_target_process_or_invalid_audit(value):
    raw = {"decoder": {"name": "auditd"}, "data": {"dstuser": "operator", "uid": "0",
           "audit": {"uid": "0", "auid": value, "session": 17}}}
    result = _project({"source": "wazuh", "entity": {"entity_hash": "host"}}, raw)
    assert result["actor_state"] == "unavailable" and "session_hash" not in result
    assert "destination_user_hash" in result and "operator" not in json.dumps(result)


def test_sessions_are_separate_from_agent_uid_and_host():
    def observe(agent="001", host="host", uid=0, session=17):
        detail = {"agent": {"id": agent}, "decoder": {"name": "auditd"},
                  "data": {"audit": {"auid": uid, "session": session}}}
        return _project({"source": "wazuh", "entity": {"entity_hash": host}}, detail)

    assert len({row["session_hash"] for row in (observe(), observe("002"), observe(host="other"),
                                               observe(uid=1), observe(session=18))}) == 5
    assert observe()["actor_hash"] == observe(session=18)["actor_hash"]
    assert "session_hash" not in observe(session="unset")


def test_iam_principal_against_recorded_cloudtrail(store, versioned_evidence, monkeypatch):
    principal = "AIDA" + "X" * 17
    event = guardduty_key()
    raw = event["detail"]
    raw["region"] = aws.region()
    raw["resource"]["accessKeyDetails"]["principalId"] = principal
    end = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)
    raw["service"]["eventLastSeen"] = iso(end)
    case, = _ingest(store, event)
    case["dry_run"] = False
    actor = {"type": "IAMUser", "principalId": principal, "accountId": raw["accountId"],
             "accessKeyId": raw["resource"]["accessKeyDetails"]["accessKeyId"]}
    payload = {"eventID": "e", "userIdentity": actor, "recipientAccountId": raw["accountId"], "awsRegion": aws.region()}
    _client(monkeypatch, {"Events": [{"EventId": "e", "EventTime": end, "EventName": "Example",
                                     "CloudTrailEvent": json.dumps(payload)}], "NextToken": "other"})
    trace = {"triage": triage.analyze(store.table, case)}
    case["decision_trace"] = trace
    case["audit"].append({"action": "enriched", "detail": {"trace": deepcopy(trace)}})
    context = investigate([case], case["case_id"], verify=_reader())["identity_context"]
    row, = context["observations"]
    assert row["recorded_cloudtrail"] == {"state": "partial", "matching_event_ids": ["e"]}
    assert principal not in json.dumps(context)
    assert not _cloudtrail(case, fingerprint("principal", "other", principal))["matching_event_ids"]
    case["audit"].pop()
    assert _cloudtrail(case, row["actor_hash"]) == {"state": "unverified_snapshot"}
