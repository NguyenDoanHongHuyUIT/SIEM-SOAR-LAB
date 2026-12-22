"""Synthetic evidence exercises scoring gates, never counted as operational findings."""
from copy import deepcopy

import pytest
from siemsoar import aws

from evaluation.evidence.case_context import asset, feedback, timeline
from evaluation.experiment import assess, catalog, freeze
from evaluation.readiness import coverage, integrity
from tests.unit.test_correlation import BUCKET, _events, _ingest
from tests.unit.test_validation import opening, trial


def test_integrity_replays_each_version_and_rejects_mutation(store):
    s3 = aws.client("s3")
    s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    first, host, _ = _events()
    again = deepcopy(first)
    again["detail"]["service"].update(count=9, eventLastSeen="2026-10-06T10:10:00Z")
    cases = _ingest(store, first, host, again)
    assert integrity(cases, s3, BUCKET)["counts"] == {"verified": 3}
    cases[0]["origin"]["evidence"]["sha256"] = "0" * 64
    assert integrity(cases, s3, BUCKET)["counts"]["digest_mismatch"] == 1
    assert integrity(cases)["counts"] == {"not_checked": 3}


def test_context_preserves_clock_identity_without_inventing_owner_or_tag():
    case = {**opening(), "enrichment": {"criticality": "high", "owner": "private-owner"},
            "audit": [{"action": "case_created", "ts": "2026-01-01T00:00:12Z"},
                      {"action": "custom", "ts": "2026-01-01T00:00:10"}]}
    assert asset(case)["criticality"] == "Unknown" and "private-owner" not in str(asset(case))
    result = timeline([case])
    assert [e["clock"] for e in result["events"]] == ["source", "audit"]
    assert result["events"][0]["original_time"] == case["event_time"]
    assert result["undated"][0]["action"] == "custom"


def test_feedback_requires_explicit_human_verdict_and_matching_audit():
    case = {**opening(), "status": "RESTORED", "approver": "cli:one", "dry_run": False,
            "verdict": "false_positive", "fp_reason": "maintenance",
            "audit": [{"action": "decision:restore:restore_fp", "actor": "cli:two",
                       "detail": {"reason": "maintenance"}}]}
    rows = feedback([case, {**case, "sample": True}, {**case, "fp_reason": "other"},
                     {**case, "status": "DISMISSED", "verdict": None}])["rows"]
    assert [r["state"] for r in rows] == ["documented_review", "excluded_or_unknown", "reason_conflict", "dismissal_only"]
    assert [r["reason"] for r in rows] == ["maintenance", None, None, None]


def test_coverage_is_exact_not_credit_for_other_techniques(monkeypatch):
    from evaluation.metrics import releases

    monkeypatch.setattr(releases, "release_metadata", lambda _: {"test.yml"})
    ref = {"attack_version": "test", "techniques": {t: {"name": t} for t in ("T1", "T2", "T3")}}
    meta = {"test": {"engine": "wazuh", "rule_id": "0", "state": "active", "mitre": ["T1", "T2", "T4"]}}
    run = {**trial(), "kind": "atomic", "techniques": ["T1"], "rules_release": "a" * 40}
    run.update(settle_seconds=60, siem_alerts=[{"timestamp": run["started_at"], "rule_id": "0", "rule_revision": "a" * 40}])
    case = {**opening(), "origin": {"rule_revision": "a" * 40}, "dry_run": False}
    scenarios = {"s": {"techniques": ["T1"], "expect": run["expect"], "kind": "atomic", "evidence": True}}
    row = {"label": "tp", "siem_rule_seen": True, "source": "wazuh", "rule_id": "0", "case_ids": ["c"]}
    trials = {"trials": [{"run_id": "r", "malicious": True, "rows": [row]}]}
    receipts = {"rows": [{"case_id": "c", "opening": True, "state": "verified"}]}

    def check():
        return coverage(meta, ref, scenarios, [run], trials, [case], receipts)

    assert check()["counts"] == {"verified": 1, "configured": 1, "unsupported": 1}
    assert check()["unknown_mappings"][0]["technique"] == "T4"
    assert check()["gaps"] == {"verified": 1, "active_unverified": 1, "no_project_mapping": 1}
    case["origin"]["rule_revision"] = "a" * 7
    assert check()["counts"]["verified"] == 0
    case["origin"]["rule_revision"] = "a" * 40
    run["siem_alerts"][0]["rule_revision"] = "b" * 40
    assert check()["excluded_observations"]["unverified_siem_observation"] == 1
    run["siem_alerts"][0]["rule_revision"] = "a" * 40
    receipts["rows"][0]["state"] = "unconfirmed"
    assert check()["counts"]["verified"] == 0
    row["label"] = "fn"
    assert check()["counts"]["partial"] == 1


def test_protocol_requires_control_later_commitment_and_unchanged_plan():
    options = catalog()
    assert "host-canary-shadow" not in options and "aws-guardduty-sample" not in options
    with pytest.raises(ValueError, match="benign"):
        freeze(options, ["host-useradd"], "test", 1, 0, "same timestamp")
    run = {**trial(), "techniques": [], "settle_seconds": 120}
    spec = {k: run[k] for k in ("expect", "kind", "malicious", "techniques", "settle_seconds")}
    plan = freeze({"s": spec, "control": {**spec, "malicious": False}}, ["s", "control"], "test", 1, 0, "test")
    plan["frozen_at"] = "2026-01-01T00:00:00Z"
    assert assess(plan, [opening()], [run], set())["exclusion_counts"] == {"no_later_commitment": 1}
    plan["frozen_at"] = "2025-12-31T23:59:59Z"
    report = assess(plan, [opening()], [run], set())
    assert report["repetitions"]["s"]["eligible"] == 1 and not report["counts_match"]
    run["settle_seconds"] = 300
    assert assess(plan, [opening()], [run], set())["exclusion_counts"] == {"protocol_mismatch": 1}


def test_local_batch_reports_actual_discrepancies(monkeypatch):
    from evaluation import load_test

    class Pool:
        @staticmethod
        def map(fn, chunks):
            assert list(chunks) == [(0, 10)]
            yield [1.0] * 10, {"expected_unique": 5, "expected_cases": 1, "created": 1, "deduplicated": 4,
                               "duplicate_delivery": 5, "workflow_stub_calls": 1, "missing_unique": 1}

    result = load_test.measure(10, Pool(), 3)
    assert not result["passed"] and result["loss_fraction"] == 0.2
    assert result["aws_cost"] is None and result["aws_throttles"] is None


def test_native_catalog_has_no_inferred_hits():
    import json

    from evaluation import ROOT
    from evaluation.readiness import native_coverage
    reference = json.loads((ROOT / "rules/reference/attack-enterprise-20.0.json").read_bytes())
    result = native_coverage(reference, [], {"trials": []}, [], {"rows": []})
    assert result["counts"]["unknown"] and result["counts"]["exact"]
    assert not any(link["verified_hits"] for row in result["rows"] for link in row["links"])


def test_benchmark_verifies_exactly_one_committed_request():
    from evaluation.load_test import MACHINE, _execution, _matches_dispatch

    payload = '{"case_id":"C","config":{}}'
    case = {"case_id": "C", "execution_arn": _execution("C"), "dispatch_confirmed_at": "now"}
    request = {"machine": MACHINE, "payload": payload}
    call = {"stateMachineArn": MACHINE, "name": "C", "input": payload}
    assert _matches_dispatch(case, request, [call])
    for calls in ([], [call, call], [dict(call, input=payload + " ")], [dict(call, name="other")]):
        assert not _matches_dispatch(case, request, calls)
    assert not _matches_dispatch(dict(case, execution_arn="other"), request, [call])
    assert not _matches_dispatch(case, {}, [call])
    assert not _matches_dispatch(case, dict(request, payload="{}"), [dict(call, input="{}")])


def test_local_worker_runs_real_dispatch_path():
    from evaluation.load_test import _worker

    times, counts = _worker((0, 4))
    assert len(times) == 4
    assert counts["created"] == counts["workflow_stub_calls"] == 1
    assert counts["deduplicated"] == 1 and counts["duplicate_delivery"] == 2
    assert counts["dispatch_mismatch"] == counts["errors"] == 0


def test_observations_keep_missing_lists_and_no_cases_distinct():
    from evaluation.experiment import observation_summary

    trials = [{"run_id": i, "scenario": "admin", "rows": [{"case_ids": []}],
               "wazuh_release": {"state": "unavailable"}} for i in ("a", "b", "c")]
    runs = [{"run_id": "a", "siem_alerts": [{"rule_id": "10"}, {"rule_id": "10"}]},
            {"run_id": "b"}, {"run_id": "c", "siem_alerts": []}]
    summary = observation_summary(trials, runs, ["admin", "other"])
    assert summary["admin"]["observed_rows_by_rule_id"] == {"10": 2}
    assert summary["admin"]["runs_with_alert_list"] == 2
    assert summary["admin"]["case_openings"] == 0
    assert summary["other"]["observed_rows_by_rule_id"] is None
    assert summary["other"]["case_openings"] is None
