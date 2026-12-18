import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from evaluation.monitoring.workflows import reconcile

MACHINE = "arn:aws:states:us-east-1:123456789012:stateMachine:test-case-workflow"
CID = "C-20261218T112233-aabbcc"
ARN = MACHINE.replace(":stateMachine:", ":execution:") + ":" + CID
CASE = {"case_id": CID, "execution_arn": ARN, "status": "NOTIFIED"}
NOW = datetime(2026, 12, 18, tzinfo=UTC)


def client(state="RUNNING", **updates):
    api = Mock()
    item = {"name": CID, "executionArn": ARN, "status": state, "stateMachineArn": MACHINE, **updates}
    machines = [{"stateMachines": [{"name": "test-case-workflow", "stateMachineArn": MACHINE}]}]
    executions = [{"executions": []}, {"executions": [item]}]
    api.get_paginator.side_effect = lambda name: Mock(paginate=Mock(return_value={
        "list_state_machines": machines, "list_executions": executions}[name]))
    return api


def gate(seconds=60):
    return [{"type": "TaskSubmitted"}, {"type": "TaskStarted", "timestamp": NOW - timedelta(seconds=60)},
            {"type": "TaskScheduled", "taskScheduledEventDetails": {"timeoutInSeconds": seconds,
                                                                    "parameters": "secret-token"}},
            {"type": "TaskStateEntered", "stateEnteredEventDetails": {"name": "NotifyApproval"}}]


@pytest.mark.parametrize("timeout,state", [(60, "deadline_elapsed"), (61, "within_deadline"),
                                            (None, "gate_deadline_unknown")])
def test_gate_uses_actual_attempt(timeout, state):
    api = client()
    api.get_execution_history.return_value = {"events": gate(timeout)}
    report = reconcile(api, "test", [CASE], NOW)
    row, = report["rows"]
    assert row["task"]["state"] == state
    assert bool(row["findings"]) == (state != "within_deadline")
    api.get_execution_history.assert_called_once_with(executionArn=ARN, reverseOrder=True,
                                                      includeExecutionData=False, maxResults=50)
    assert "secret-token" not in json.dumps(report) and "123456789012" not in json.dumps(report)


def test_no_stale_timeout_after_task_failed():
    api = client()
    api.get_execution_history.return_value = {"events": [{"type": "TaskFailed"}, *gate()]}
    report = reconcile(api, "test", [CASE], NOW)
    assert report["finding_counts"] == {"task_unresolved": 1}


@pytest.mark.parametrize("state,status,flags", [
    ("ABORTED", "ISOLATED", ["closed_with_open_case", "execution_aborted"]),
    ("TIMED_OUT", "NEW", ["closed_with_open_case", "execution_timed_out"]),
    ("SUCCEEDED", "FAILED", ["outcome_conflict"]),
    ("SUCCEEDED", "EXPIRED", []),
    ("FAILED", "RESTORED", ["execution_failed", "outcome_conflict"]),
])
def test_terminal_outcomes(state, status, flags):
    api = client(state)
    report = reconcile(api, "test", [{**CASE, "status": status}])
    assert report["rows"][0]["findings"] == flags
    api.get_execution_history.assert_not_called()


def test_manual_recovery_needs_evidence():
    digest = "d" * 64
    attempts = [{"verified": True, "evidence_sha256": digest}, {"verified": True},
                {"verified": False}, {"verified": True, "evidence_sha256": "bad"}]
    case = {**CASE, "status": "FAILED", "pre_action_state_ref": {"sha256": digest},
            "audit": [{"action": "manual_recovery", "detail": detail} for detail in attempts]}
    result = reconcile(client("FAILED"), "test", [case])["rows"][0]["recovery"]
    assert result["record_checks"] == {"verified_with_matching_reference": 1, "unverified": 1,
                                       "verification_failed": 1, "digest_conflict": 1}
    assert result["live_resource_checked"] is False


def test_missing_reference_conflict_and_unmatched_execution():
    case = {**CASE, "execution_arn": None}
    report = reconcile(client("SUCCEEDED"), "test", [{**case, "status": "DISMISSED"}])
    assert report["finding_counts"] == {"missing_execution_reference": 1}
    api = client(executionArn="wrong")
    assert reconcile(api, "test", [CASE])["finding_counts"] == {"execution_reference_conflict": 1}
    api.get_execution_history.assert_not_called()
    report = reconcile(client(name="private-name"), "test", [CASE])
    assert report["finding_counts"] == {"history_not_observed": 1}
    assert report["unmatched_executions"] == [{"case_id": None, "execution_status": "RUNNING"}]


def test_incomplete_inventory_is_not_a_missing_execution():
    api = client()
    api.get_paginator.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "ListExecutions")
    assert reconcile(api, "test", [CASE]) == {"inventory": "unavailable", "cases": 1, "executions": None}
