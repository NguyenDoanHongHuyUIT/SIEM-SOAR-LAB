import pytest

from evaluation import evaluate as ev
from evaluation.dashboard import render_dashboard

CASE = {"case_id": "C-1", "status": "RESTORED", "source": "wazuh", "rule_id": "R",
        "created_at": "2026-12-15T01:00:05Z", "notified_at": "2026-12-15T01:00:09Z",
        "verdict": "true_positive", "approver": "slack:user", "resource_id": "lab-1",
        "response_plan": {"type": "none"}}
RUN = {"run_id": "run-a", "kind": "fixture", "target": "lab-1", "malicious": True, "scenario": "check",
       "started_at": "2026-12-15T01:00:00Z", "ended_at": "2026-12-15T01:00:10Z",
       "expect": [{"source": "wazuh", "rule_id": "R", "expected_plan": "none"}]}


@pytest.mark.parametrize("case,run,basis", [
    ({"sample": True}, {}, "provider_sample"),
    ({"run_id": "run-a"}, {}, "event_id"),
    ({"approver": "sim:run-a"}, {}, "runner_action"),
    ({}, {"target_unique": True}, "unique_target"),
    ({}, {}, "target_window"),
    ({"run_id": "run-a", "approver": "sim:run-b"}, {}, "conflict"),
    ({}, {"execution_error": "error"}, "invalid_run"),
    ({}, {"target": None}, "time_only"),
    ({}, {"expect": []}, "unexpected_rule"),
    ({"run_id": "run-a"}, {"expect": RUN["expect"] * 2}, "unexpected_rule"),
    ({"run_id": "run-a", "source": "guardduty"}, {}, "unexpected_rule"),
    ({"run_id": "run-a", "source_check": {"state": "digest_mismatch"}}, {}, "evidence_conflict"),
    ({"run_id": "run-a", "resource_id": "other"}, {}, "target_conflict"),
    ({"verdict": None}, {"kind": "guardduty_sample"}, "no_link"),
])
def test_explain_origin_without_converting_lab_verdict_to_real_threat(case, run, basis):
    c, r = {**CASE, **case}, {**RUN, **run}
    r["predeclared"] = {**r, "recorded_at": r["started_at"]}
    a = ev.attribution(c, [r])
    assert a["basis"] == basis and a["verdict"] != "threat"
    score = ev.decision_quality([c], [r], {"C-1": "tp"})
    assert (a["kind"] == "simulation") == (basis == "event_id")
    if a["kind"] == "simulation":
        assert score["scored"] == 1 and a["scenario"] == "check"
    else:
        assert score["scored"] == 0 and a["scenario"] is None


def test_sample_window_cannot_absorb_a_regular_case():
    case = {**CASE, "source": "guardduty"}
    sample_run = {**RUN, "kind": "guardduty_sample", "evaluation_scope": "pipeline_only",
                  "expect": [{"source": "guardduty", "rule_id": "R"}]}
    assert ev.attribute(case, [sample_run]) == (None, None)
    assert ev.attribute({**case, "sample": True}, [sample_run])[0] == sample_run
    assert ev.attribute({**case, "sample": True}, [RUN]) == (None, None)


def test_overlap_is_not_resolved_by_picking_the_first_run():
    runs = [RUN, {**RUN, "run_id": "run-b"}]
    a = ev.attribution(CASE, runs)
    assert a["basis"] == "ambiguous" and a["kind"] == "unknown" and not a["run_id"]
    assert ev.decision_quality([CASE], runs, {"C-1": "tp"})["scored"] == 0


def test_verdict_needs_explicit_review_and_no_test_evidence():
    def verdict(**overrides):
        return ev.attribution({**CASE, **overrides}, [])["verdict"]

    assert verdict() == "threat"
    assert verdict(verdict="false_positive") == "false_alarm"
    assert verdict(verdict="benign") == "benign"
    assert verdict(status="DISMISSED", verdict=None) == "unverified"
    assert verdict(approver=None) == verdict(approver="sim:run-a") == verdict(dry_run=True) == "unverified"
    assert verdict(run_id="run-missing") == "unverified"


def test_origin_counts_and_escaped_scenario_in_both_reports():
    m = ev.compute_metrics([{**CASE, "run_id": "run-a"}], [{**RUN, "scenario": "<unsafe>"}])
    assert m["origins"] == {"simulation": 1, "sample": 0, "unknown": 0}
    html = render_dashboard(m)
    assert "1 liên kết mô phỏng" in ev.render_markdown(m)
    assert "Gắn với mô phỏng" in html and "&lt;unsafe&gt;" in html and "<unsafe>" not in html
    assert "slack:user" not in html and "lab-1" not in html
