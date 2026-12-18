from copy import deepcopy

import pytest
from botocore.exceptions import ClientError
from siemsoar import aws, pipeline
from siemsoar.detection import schema
from siemsoar.util import iso

from evaluation.dashboard import render_dashboard
from evaluation.evaluate import compute_metrics, decision_quality
from evaluation.evidence.provenance import lineage, read_history
from evaluation.evidence.source_check import reader
from tests.fixtures import events


def test_all_deliveries_checked_and_replay_not_counted(store):
    bucket = "siemsoar-evidence-test"
    s3 = aws.client("s3")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    event = events.guardduty_instance()
    pipeline.ingest(schema.normalize_event(event), store, start=lambda _: "fixture")
    event["detail"]["service"]["count"] += 1
    event["detail"]["title"] = "Second <alert> 日本語"
    for expected in ("deduplicated", "duplicate_delivery"):
        assert pipeline.ingest(schema.normalize_event(event), store, start=lambda _: "fixture")["action"] == expected
    cases, runs = read_history(store.table)
    case, = cases
    check = reader(s3, bucket)
    check(cases)
    chain = lineage(case)
    assert chain["state"] == "verified" and chain["verified"] == 2
    page = render_dashboard(compute_metrics(cases, runs))
    assert "Second &lt;alert&gt; 日本語" in page and "gd-finding-1" not in page
    merged = next(e for e in case["audit"] if e["action"] == "alert_deduplicated")
    origin = merged["detail"]["origin"]
    original = deepcopy(origin)
    for field in ("sha256", "version_id"):
        origin["evidence"][field] = "bad"
        check(cases)
        assert lineage(case)["state"] == ("conflict" if field == "sha256" else "unknown")
        origin.update(deepcopy(original))
    origin["delivery_id"] = case["origin"]["delivery_id"]
    check(cases)
    assert lineage(case)["state"] == "conflict" and lineage(case)["verified"] == 0
    assert merged["source_check"]["state"] == "reference_mismatch"
    merged["detail"].pop("origin")
    check(cases)
    assert lineage(case)["state"] == "unknown"
    case["alert_count"] += 1
    assert lineage(case)["state"] == "conflict"


def test_expectation_is_independent_of_final_result(store):
    run = {"run_id": "test", "scenario": "fixture", "malicious": True, "kind": "fixture",
           "expect": [{"source": "wazuh", "rule_id": "1", "expected_plan": "none"}]}
    store.record_expectation(run)
    with pytest.raises(ClientError, match="ConditionalCheckFailed"):
        store.record_expectation(run)
    assert not read_history(store.table)[1]
    store.put_run({**run, "started_at": iso()})
    case = {"case_id": "C", "run_id": "test", "source": "wazuh", "rule_id": "1", "notified_at": iso(),
            "response_plan": {"type": "none"}}

    def score(r):
        return decision_quality([case], [r], {"C": "tp"})

    result, = read_history(store.table)[1]
    assert score(result)["accuracy"] == 1
    for snapshot, reason in [(None, "no_snapshot"), ({**result["predeclared"], "expect": []}, "changed_expectation"),
                             ({**result["predeclared"], "recorded_at": "2099-01-01T00:00:00Z"}, "invalid_snapshot_time")]:
        d = score({**result, "predeclared": snapshot})
        assert d["cases"][0]["reason"] == reason and d["scored"] == d["plans_checked"] == 0
    store.put_run({**result, "expect": [{**run["expect"][0], "expected_plan": "ec2_isolate"}]})
    assert score(read_history(store.table)[1][0])["cases"][0]["reason"] == "changed_expectation"


@pytest.mark.parametrize("expect", [[], [{"expected_plan": "none"}]])
def test_runner_refuses_to_begin_without_persisting_plan(monkeypatch, expect):
    from unittest.mock import Mock

    from simulation import runner
    scenario = {"title": "fixture", "kind": "fixture", "malicious": False, "expect": expect}
    monkeypatch.setattr(runner, "load_scenarios", lambda: {"fixture": scenario})
    r = runner.Runner.__new__(runner.Runner)
    r.store, r.log, r.rules_release, r.dry_run = Mock(), Mock(), Mock(return_value=None), True
    r.run("fixture")
    r.store.record_expectation.assert_not_called()
    r.dry_run = False
    r.store.record_expectation.side_effect = RuntimeError("write failed")
    with pytest.raises(RuntimeError, match="write failed"):
        r.run("fixture")
    r.store.put_run.assert_not_called()
