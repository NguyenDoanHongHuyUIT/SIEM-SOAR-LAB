"""Fixtures exercise accounting, never detection performance."""
from copy import deepcopy

import pytest
from siemsoar import aws

from evaluation.evidence.correlation import evidence_reader
from evaluation.validation import validate
from tests.unit.test_correlation import BUCKET, _events, _ingest


def trial(malicious=True):
    plan = {"run_id": "r", "kind": "test", "scenario": "s", "malicious": malicious,
            "expect": [{"source": s, "rule_id": str(i)} for i, s in enumerate(("wazuh", "suricata"))]}
    return {**plan, "target": "host", "predeclared": {**deepcopy(plan), "recorded_at": "2026-01-01T00:00:00Z"},
            "started_at": "2026-01-01T00:00:01Z", "ended_at": "2026-01-01T00:01:00Z",
            "result": {"observed_cases": ["c"]}, "siem_alerts": [{"rule_id": "1"}]}


def opening():
    return {"case_id": "c", "source": "wazuh", "rule_id": "0", "resource_id": "host", "sample": False,
            "created_at": "2026-01-01T00:00:12Z", "event_time": "2026-01-01T07:00:09+07:00"}


def test_separate_receipts_and_siem_observations():
    report = validate([opening()], [trial()], set())
    a, b = report["trials"][0]["rows"]
    assert (a["label"], a["siem_rule_seen"]) == ("fn", True)
    assert (b["label"], b["siem_rule_seen"]) == ("tp", False)
    assert report["co_observation"][0]["not_both_observed"] == 1
    assert report["case_openings_by_source"]["suricata"]["recall"] == 0
    assert report["event_to_case"]["seconds_by_source"]["wazuh"]["mean"] == 3
    assert report["benign"]["fraction"] is None


def test_benign_fraction_counts_each_run_once():
    run = trial(False)
    run["result"]["observed_cases"].append("other")
    cases = [opening(), {**opening(), "case_id": "other"}]
    report = validate(cases, [run], set())
    assert report["benign"] == {"runs": 1, "runs_with_fp": 1, "fraction": 1}
    assert report["case_openings_by_source"]["wazuh"] == {"counts": {"fp": 1}, "recall": None}


@pytest.mark.parametrize("change,reason", [
    ({"sample": True}, "sample"), ({"predeclared": None}, "no_snapshot"),
    ({"expect": []}, "changed_expectation"), ({"result": {}}, "missing_observation"),
    ({"target": None}, "missing_target"), ({"observation_error": "error"}, "invalid_run"),
    ({"result": {"observed_cases": []}}, "observation_mismatch")])
def test_unusable_observations(change, reason):
    report = validate([opening()], [{**trial(), **change}], set())
    assert report["exclusion_counts"] == {reason: 1}
    assert not report["trials"] and not report["case_openings_by_source"]


def test_clock_and_canary():
    report = validate([{**opening(), "event_time": "2027-01-01T00:00:00Z"}], [], set())
    assert report["event_to_case"]["excluded"] == {"negative_delay": 1}
    assert validate([opening()], [trial()], {"0"})["exclusion_counts"] == {"canary_rule": 1}


def test_pair_requires_replayed_openings(store):
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    cases = _ingest(store, *_events()[1:])
    run = trial()
    run.update(target=cases[0]["resource_id"], started_at=min(c["created_at"] for c in cases),
               ended_at=max(c["created_at"] for c in cases))
    run["result"]["observed_cases"] = [c["case_id"] for c in cases]
    run["expect"] = [{"source": c["source"], "rule_id": c["rule_id"]} for c in cases]
    run["predeclared"]["expect"] = deepcopy(run["expect"])

    def check(gap):
        report = validate(cases, [run], set(), verify=evidence_reader(client, BUCKET), gap=gap)
        return report["trials"][0]["pairs"][0]["state"]

    assert check(300) == "linked"
    assert check(299) == "no_direct_link"
    cases[0]["origin"]["evidence"]["sha256"] = "0" * 64
    assert check(300) == "incomplete_evidence"


def test_response_intervals_require_unique_ordered_non_simulated_stages():
    from evaluation.validation import response_intervals

    actions = ["case_created", "notified:approval", "decision:approval:approve", "status:ISOLATED"]
    rows = [{"action": action, "ts": f"2026-01-01T00:00:0{i}Z"} for i, action in enumerate(actions)]
    rows[-1]["detail"] = {"dry_run": False}
    case = {**opening(), "audit": rows}
    data = response_intervals([case, dict(case, dry_run=True), dict(case, audit=rows + rows[:1]),
                               dict(case, audit=[*rows[:-1], dict(rows[-1], ts=rows[0]["ts"])])], set())
    assert data["seconds"]["approval_to_isolated"]["p50"] == 1
    assert data["seconds"]["opening_to_isolated"]["n"] == 1
    assert data["excluded"] == {"simulation_or_unknown": 1, "missing_or_multiple_stages": 1, "invalid_times": 1}
    assert response_intervals([], set())["seconds"]["approval_to_isolated"]["p50"] is None
