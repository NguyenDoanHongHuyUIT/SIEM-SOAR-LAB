from unittest.mock import Mock

import pytest
from handlers import restore

from evaluation import evaluate as ev
from tests.fixtures.trials import trials


def trial():
    return trials([{"malicious": True, "scenario": "fixture", "techniques": ["T1"],
                    "expect": [{"source": "wazuh", "rule_id": "1", "expected_plan": "none"}],
                    "siem_alerts": [{"rule_id": "1"}]}])[0]


@pytest.mark.parametrize("change,why", [
    ({"kind": "guardduty_sample"}, "sample"),
    ({"sample": True}, "sample"),
    ({"siem_alerts": [{"rule_id": "1", "sample": True}]}, "sample"),
    ({"evaluation_scope": "pipeline_only"}, "pipeline_only"),
    ({"canary": True}, "pipeline_only"),
    ({"malicious": None}, "unknown_truth"),
    ({"malicious": "false"}, "unknown_truth"),
    ({"malicious": False}, "changed_expectation"),
    ({"expect": []}, "changed_expectation"),
    ({"predeclared": None}, "no_snapshot"),
    ({"started_at": "2025-01-01T00:00:00Z"}, "invalid_snapshot_time"),
])
def test_ineligible_trials_cannot_raise_or_lower_scores(change, why):
    run = {**trial(), **change}
    case = {"case_id": "C", "source": "wazuh", "rule_id": "1", "status": "NOTIFIED",
            "run_id": run["run_id"], "notified_at": run["started_at"], "response_plan": {"type": "none"}}
    result = ev.compute_metrics([case], [run])
    assert result["trial_eligibility"] == {why: 1}
    assert not result["detection_quality"]["rules"] and not result["detection_quality"]["benign_runs"]
    assert not result["decision_quality"]["scored"]
    assert not result["attack_coverage"]["techniques_detected"]
    assert all(not (r["tp"] or r["fp"] or r["fn"]) for r in result["rule_quality"].values())


@pytest.mark.parametrize("choice", [None, {}, {"decision": "approve"}, {"decision": "invalid"}])
def test_restore_rejects_missing_verdict_before_side_effects(monkeypatch, choice):
    load = Mock()
    monkeypatch.setattr(restore, "load", load)
    with pytest.raises(ValueError, match="Explicit restore verdict"):
        restore.handler({"op": "execute", "state": {"restore_decision": choice}})
    load.assert_not_called()


def test_sample_merged_into_case_cannot_supply_detection_evidence(monkeypatch):
    run = trial()
    case = {"case_id": "S", "source": "wazuh", "rule_id": "1", "status": "DISMISSED", "sample": True}
    monkeypatch.setattr(ev, "merged_in_run", lambda *_: True)
    result = ev.classify([case], [run])
    assert result["labels"]["S"] == "sample"
    assert result["rules"]["1"]["tp_merged"] == result["rules"]["1"]["tp"] == 0
