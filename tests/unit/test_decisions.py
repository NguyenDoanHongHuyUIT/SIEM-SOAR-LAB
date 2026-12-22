import json

import pytest
from handlers import ingest as ingest_handler
from handlers import notify as notify_handler
from siemsoar.decision.approval import DecisionRejected, apply_decision
from siemsoar.states import Status

from tests.fixtures import events as ev


def _notified_case(store, event=None, token="TASK-TOKEN"):
    cid = ingest_handler.handler(event or ev.guardduty_instance())["case_id"]
    notify_handler.handler({"op": "request", "gate": "approval", "task_token": token,
                            "state": {"case_id": cid, "config": {"approval_timeout": 60}}})
    return cid


def test_request_stores_token_and_marks_notified(store, sfn):
    cid = _notified_case(store)
    assert store.get_case(cid)["status"] == "NOTIFIED"
    assert store.has_open_token(cid, "approval")


def test_approve_moves_state_and_resumes_workflow_once(store, sfn):
    cid = _notified_case(store)
    out = apply_decision(store, cid, "approval", "approve", "slack:U1")
    assert out["decision"] == "approve"
    assert store.get_case(cid)["status"] == "APPROVED" and store.get_case(cid)["approver"] == "slack:U1"
    assert sfn.success == [("TASK-TOKEN", {**out})]
    with pytest.raises(DecisionRejected):  # double click
        apply_decision(store, cid, "approval", "approve", "slack:U2")
    with pytest.raises(DecisionRejected):  # conflicting second click
        apply_decision(store, cid, "approval", "dismiss", "slack:U2")
    assert len(sfn.success) == 1


def test_dismiss(store, sfn):
    cid = _notified_case(store)
    apply_decision(store, cid, "approval", "dismiss", "slack:U1")
    assert store.get_case(cid)["status"] == "DISMISSED"
    assert json.dumps(sfn.success[0][1])  # JSON serialisable


def test_plan_mismatch_rejected_without_consuming_token(store, sfn):
    cid = _notified_case(store, ev.SURICATA)  # response plan none
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve", "slack:U1")
    assert store.has_open_token(cid, "approval")
    apply_decision(store, cid, "approval", "acknowledge", "slack:U1")
    assert store.get_case(cid)["status"] == "ACKNOWLEDGED"


def test_unknown_values_and_missing_token(store, sfn):
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve", "x")  # no token yet (not notified)
    cid2 = _notified_case(store, ev.guardduty_instance(fid="g2", instance_id="i-0bbb1234def567890"))
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid2, "approval", "nuke", "x")
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid2, "restore", "restore_tp", "x")
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid2, "weird", "x", "x")


def test_expired_workflow_does_not_leave_case_approved(store, sfn):
    cid = _notified_case(store)
    store.transition(cid, Status.EXPIRED)
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve", "slack:U1")
    assert store.get_case(cid)["status"] == "EXPIRED"


def test_transient_step_functions_failure_can_be_retried(store, sfn):
    """send_task_success fails after the case moved to APPROVED: the click must be retryable, not strand the case."""
    cid = _notified_case(store)
    sfn.fail_success = 1
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve", "slack:U1")
    assert store.get_case(cid)["status"] == "APPROVED" and store.has_open_token(cid, "approval")
    apply_decision(store, cid, "approval", "approve", "slack:U1")
    assert len(sfn.success) == 1 and not store.has_open_token(cid, "approval")
    with pytest.raises(DecisionRejected):  # still single use
        apply_decision(store, cid, "approval", "approve", "slack:U1")
    with pytest.raises(DecisionRejected):  # and a different decision never overrides it
        apply_decision(store, cid, "approval", "dismiss", "slack:U1")


def test_approve_and_stop_moves_state_and_reaches_the_workflow(store, sfn):
    cid = _notified_case(store)
    out = apply_decision(store, cid, "approval", "approve_and_stop", "slack:U1")
    case = store.get_case(cid)
    assert out["decision"] == "approve_and_stop" and case["status"] == "APPROVED"
    assert case["approval_decision"] == "approve_and_stop" and sfn.success == [("TASK-TOKEN", {**out})]


def test_approve_and_stop_is_only_for_an_instance_isolation(store, sfn):
    key = _notified_case(store, ev.guardduty_key())
    with pytest.raises(DecisionRejected, match="only for an instance isolation"):
        apply_decision(store, key, "approval", "approve_and_stop", "slack:U1")
    none = _notified_case(store, ev.SURICATA, token="T2")
    with pytest.raises(DecisionRejected, match="use acknowledge"):
        apply_decision(store, none, "approval", "approve_and_stop", "slack:U1")
    assert store.has_open_token(key, "approval") and store.has_open_token(none, "approval")


def test_second_click_of_the_other_approve_button_is_rejected(store, sfn):
    cid = _notified_case(store)
    apply_decision(store, cid, "approval", "approve", "slack:U1")
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve_and_stop", "slack:U2")
    assert len(sfn.success) == 1 and sfn.success[0][1]["decision"] == "approve"


def test_retry_after_a_transient_failure_must_repeat_the_same_approve_variant(store, sfn):
    """Both variants move the case to APPROVED; only the retry of the variant recorded with the status may resume it."""
    cid = _notified_case(store)
    sfn.fail_success = 1
    with pytest.raises(DecisionRejected):
        apply_decision(store, cid, "approval", "approve", "slack:U1")
    with pytest.raises(DecisionRejected, match="already handled"):
        apply_decision(store, cid, "approval", "approve_and_stop", "slack:U2")
    assert sfn.success == [] and store.has_open_token(cid, "approval")
    assert apply_decision(store, cid, "approval", "approve", "slack:U1")["decision"] == "approve"


def test_retry_resumes_a_case_approved_before_the_decision_was_recorded(store, sfn):
    """A case left APPROVED by the previous release has no approval_decision: it can only have been a plain approve."""
    cid = _notified_case(store)
    store.transition(cid, Status.APPROVED, actor="slack:U1", approver="slack:U1")
    assert apply_decision(store, cid, "approval", "approve", "slack:U1")["decision"] == "approve"


@pytest.mark.parametrize("concurrent_alert", [False, True])
def test_reviewed_decision(store, sfn, tmp_path, monkeypatch, concurrent_alert):
    from evaluation.intel.investigation import investigate, review_reference

    cid = _notified_case(store)
    case = store.get_case(cid)
    path = tmp_path / "review.json"
    path.write_text(json.dumps(investigate([case], cid)), encoding="utf8")
    ref = review_reference(path, case)
    detail = {"investigation": ref}
    if concurrent_alert:
        transition = store.transition

        def race(*args, **kwargs):
            store.update_case(cid, alert_count=case["alert_count"] + 1)
            return transition(*args, **kwargs)

        monkeypatch.setattr(store, "transition", race)
        with pytest.raises(DecisionRejected, match="new alert"):
            apply_decision(store, cid, "approval", "dismiss", "cli:UTEST", channel="cli", detail=detail)
        assert store.has_open_token(cid, "approval")
        assert store.get_case(cid)["status"] == "NOTIFIED"
        assert not sfn.success
        return

    apply_decision(store, cid, "approval", "dismiss", "cli:UTEST", channel="cli", detail=detail)
    saved = store.get_case(cid)
    assert saved["approval_investigation"] == ref and "expected_alert_count" not in saved
    audit = [r for r in store.list_audit(cid) if r["action"] == "decision:approval:dismiss"]
    assert audit[0]["detail"]["investigation"] == ref
    assert ref["sha256"] not in json.dumps(sfn.success)


def test_rule_review_needs_explicit_evidence_and_conflict_flags():
    from siemsoar.decision import review

    evidence = {"version_id": "v1", "sha256": "a" * 64, "truncated": False}
    origin = {"source": "wazuh", "rule_id": "100110", "rule_revision": "b" * 40, "run_id_conflict": False,
              "evidence": evidence, "selection": {"lifecycle": ["siemsoar_active"], "response_groups": ["resp_ec2_isolate"]}}
    case = {"origin": origin, "source": "wazuh", "rule_id": "100110", "response_plan": {"type": "ec2_isolate"}}
    assert review.eligible(case)
    del evidence["truncated"]
    del origin["run_id_conflict"]
    assert not review.eligible(case)
    failures = {k for k, v in review.eligibility_checks(case).items() if not v}
    assert failures == {"evidence.not_truncated", "no_run_id_conflict"}
