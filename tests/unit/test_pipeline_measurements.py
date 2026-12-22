"""Synthetic timestamps and trial rows are regression tests, never field evidence."""
from datetime import UTC, datetime, timedelta

import pytest

from evaluation.metrics.pipeline import pipeline_times, source_overlap

NOW = datetime(2026, 1, 2, tzinfo=UTC)


def stamp(seconds):
    return (NOW - timedelta(seconds=seconds)).isoformat()


def opening():
    return {"case_id": "a", "source": "wazuh", "rule_id": "r", "dry_run": False, "sample": False,
            "created_at": stamp(8), "event_time": stamp(10), "origin": {"entity": {"sample": False}},
            "audit": [{"ts": stamp(7), "action": "case_created", "detail": {"source": "wazuh", "rule_id": "r"}},
                      {"ts": stamp(5), "action": "enriched"},
                      {"ts": stamp(1), "action": "notified:approval", "detail": {"sns": True}}]}


def measure(case, state="verified", runs=()):
    receipts = {"rows": [{"case_id": "a", "opening": True, "state": state}]}
    return pipeline_times([case], runs, receipts, set(), NOW)


def test_source_timestamp_requires_verified_evidence_and_known_mode():
    case = opening()
    report = measure(case)
    row, = report["rows"]
    assert row["seconds"] == {"creation_audit_to_enriched": 2, "enriched_to_notification_audit": 4,
                              "creation_audit_to_notification_audit": 6, "event_to_creation_audit": 3,
                              "event_to_notification_audit": 9}
    assert row["context"] == "no_recorded_overlap"
    assert report["groups"][0]["seconds"]["event_to_notification_audit"]["n"] == 1
    for legacy in (measure(case, "missing_reference"), measure(dict(case, dry_run=None))):
        assert legacy["rows"][0]["scope"] == "audit_only"
        assert "event_to_notification_audit" not in legacy["rows"][0]["seconds"]
    run = {"started_at": stamp(12), "ended_at": stamp(2)}
    assert measure(case, runs=[run])["rows"][0]["context"] == "possible_trial"
    run["result"] = {"observed_cases": ["a"]}
    assert measure(case, runs=[run])["rows"][0]["context"] == "listed_by_runner"


@pytest.mark.parametrize("change,reason", [
    ({"sample": True}, "sample_or_unknown"), ({"run_id": "x"}, "trial_or_conflict"),
    ({"dry_run": True}, "dry_run"), ({"created_at": stamp(3)}, "invalid_stage_times"),
    ({"event_time": stamp(2)}, "invalid_source_time"), ({"event_time": "2026-01-01"}, "invalid_source_time"),
])
def test_exclusions(change, reason):
    assert measure(opening() | change)["excluded"] == {reason: 1}


def test_missing_duplicate_or_failed_stages():
    case = opening()
    audit = case["audit"]
    assert measure(dict(case, audit=audit[:2]))["excluded"] == {"missing_notified:approval": 1}
    assert measure(dict(case, audit=audit + audit[1:2]))["excluded"] == {"multiple_enriched": 1}
    audit[-1]["detail"] = {"sns": "true", "slack": False}
    assert measure(case)["excluded"] == {"no_confirmed_channel": 1}


def test_overlap_groups_only_joint_requirements_and_verified_hits():
    def trial(key, hit, release="a"):
        rows = [{"source": s, "rule_id": rule, "case_ids": [rule] if s in hit else [],
                 "label": "tp" if s in hit else "fn"} for s, rule in (("wazuh", "1"), ("wazuh", "2"), ("suricata", "3"))]
        return {"run_id": key, "malicious": True, "scenario": "x", "rules_release": release * 40, "rows": rows}

    trials = [trial("a", ["wazuh"]), trial("b", ["wazuh", "suricata"]), trial("c", []), trial("d", [], "b")]
    first, second = source_overlap(trials, {"1", "2", "3"})["groups"]
    assert first["sources"]["wazuh"] == {"sole": 1, "shared": 1, "absent": 1}
    assert first["sources"]["suricata"] == {"sole": 0, "shared": 1, "absent": 2}
    assert len(second["runs"]) == 1
    assert source_overlap(trials, {"1"})["excluded"] == {"unverified_opening": 2}
    trials[0]["rows"][-1]["label"] = "optional"
    assert source_overlap(trials[:1], set())["excluded"] == {"no_joint_positive_expectation": 1}
