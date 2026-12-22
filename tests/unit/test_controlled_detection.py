"""Invented records test the accounting gates, never detector performance."""
import pytest

from evaluation.metrics import controlled

SHA = "a" * 40
META = {"wazuh-7": {"engine": "wazuh", "rule_id": 7}}


def setup_records(monkeypatch):
    monkeypatch.setattr(controlled, "release_metadata", lambda _: {"wazuh-7.yml"})
    plan = {"frozen_at": "2026-01-01T00:00:00Z", "wazuh_rule": "7", "scenarios": {
        "positive": {"malicious": True, "expect": [{"source": "wazuh", "rule_id": "7"}]},
        "control": {"malicious": False, "expect": [{"source": "wazuh", "rule_id": "8"}]}}}
    runs = [{"run_id": str(i), "started_at": "2026-01-02T00:00:00Z", "ended_at": "2026-01-02T00:01:00Z",
             "rules_release": SHA, "settle_seconds": 30,
             "siem_alerts": [{"rule_id": rule, "timestamp": "2026-01-02T00:00:10Z", "rule_revision": SHA}
                             for rule in alerts]}
            for i, alerts in enumerate([["7", "7"], ["8"], ["7"], ["8"]])]
    report = {"counts_match": True, "local_workflow_matches": True, "excluded": [],
              "trials": [{"run_id": str(i), "malicious": i < 2} for i in range(4)]}
    return plan, report, runs


def test_equal_weight_and_pre_freeze_exclusions(monkeypatch):
    plan, report, runs = setup_records(monkeypatch)
    report["excluded"].append({"run_id": "past"})
    runs.append({"run_id": "past", "scenario": "positive", "started_at": "2025-01-02T00:00:00Z"})
    result = controlled.controlled_detection(plan, report, runs, META)
    assert result["counts_by_release"][SHA] == {"tp": 1, "tn": 1, "fp": 1, "fn": 1}
    assert all(v["fraction"] == 0.5 and v["trials"] == 2 and v["ci95"] for v in result["rates"].values())
    runs[-1]["started_at"] = "2026-01-03T00:00:00Z"
    assert controlled.controlled_detection(plan, report, runs, META)["rates"] is None


@pytest.mark.parametrize("change", ["missing", "silence", "revision", "mixed", "late", "local_drift", "extra", "legacy"])
def test_missing_telemetry_or_drift_never_scores(monkeypatch, change):
    plan, report, runs = setup_records(monkeypatch)
    control = runs[-1]
    if change == "missing":
        del control["siem_alerts"]
    elif change == "silence":
        control["siem_alerts"] = []
    elif change == "revision":
        control["siem_alerts"][0]["rule_revision"] = SHA[:8]
    elif change == "mixed":
        control["siem_alerts"][0]["rule_revision"] = control["rules_release"] = "b" * 40
    elif change == "late":
        control["siem_alerts"][0]["timestamp"] = "2026-01-02T00:01:31Z"
    elif change == "local_drift":
        report["local_workflow_matches"] = False
    elif change == "extra":
        report["counts_match"] = False
    else:
        del plan["wazuh_rule"]
    assert controlled.controlled_detection(plan, report, runs, META)["rates"] is None


def test_no_guessing_across_engines_or_ambiguous_rules(monkeypatch):
    plan, _, _ = setup_records(monkeypatch)
    for meta in ({}, {**META, "other": META["wazuh-7"]}, {"s": {"engine": "suricata", "wazuh_rule_id": 7}}):
        with pytest.raises(ValueError):
            controlled.validate_endpoint(plan["scenarios"], "7", meta)
    plan["scenarios"]["control"]["expect"][0]["rule_id"] = "7"
    with pytest.raises(ValueError):
        controlled.validate_endpoint(plan["scenarios"], "7", META)
