"""Offline tests for historical notification evidence, with no external delivery."""
import hashlib
import json
from unittest.mock import Mock

from botocore.exceptions import ClientError

from evaluation import ROOT
from evaluation.monitoring import receipts


def test_approval_path_checks_identity_order_and_pagination():
    client = Mock()
    machine = "arn:aws:states:test:123:stateMachine:workflow"
    case = {"case_id": "c", "execution_arn": "other"}
    assert receipts.approval_path(client, machine, case) == "missing_or_mismatched_execution"
    client.get_paginator.assert_not_called()
    case["execution_arn"] = receipts.execution_arn(machine, "c")
    pages = client.get_paginator.return_value.paginate
    enter = {"events": [{"stateEnteredEventDetails": {"name": "NotifyApproval"}}]}
    pages.return_value = [enter]
    assert receipts.approval_path(client, machine, case) == "unexpected_order"
    pages.return_value = [{"events": [{"stateEnteredEventDetails": {"name": "Enrich"}}]}, enter]
    assert receipts.approval_path(client, machine, case) == "entered"
    assert pages.call_args.kwargs["includeExecutionData"] is False
    pages.side_effect = ClientError({"Error": {"Code": "ExecutionDoesNotExist"}}, "GetExecutionHistory")
    assert receipts.approval_path(client, machine, case) == "unavailable"


def test_notification_requires_positive_receipts(monkeypatch):
    record = {"evidence_checks": {"opening_alert": "match"}, "selection_replay": "match"}
    monkeypatch.setattr(receipts, "decision_record", lambda *args: record)
    monkeypatch.setattr(receipts, "verify_evidence", lambda *args: True)
    monkeypatch.setattr(receipts, "approval_path", lambda *args: "entered")
    case = {"origin": {"selection": {"lifecycle": ["siemsoar_active"]}}, "dry_run": False,
            "sample": False, "notified_at": "recorded", "audit": [{"action": "notified:approval", "detail": {"sns": True}}]}

    def linked(**changes):
        return receipts.receipt({**case, **changes}, "machine", "bucket", None)["linked_to_notification"]

    assert linked()
    assert not linked(sample=True) and not linked(dry_run=True) and not linked(origin={})
    assert not linked(audit=[]) and not linked(notified_at=None)
    assert not linked(audit=[{"action": "notified:approval", "detail": {"sns": "false"}}])
    monkeypatch.setattr(receipts, "verify_evidence", lambda *args: False)
    assert not linked()


def test_manager_observation_matches_frozen_inputs():
    import yaml

    content = (ROOT / "lab/manager-check.json").read_bytes()
    plan = json.loads(content)
    result = json.loads((ROOT / "lab/manager-observation.json").read_bytes())
    assert result["plan_sha256"] == hashlib.sha256(content).hexdigest()
    assert result["service"] == "active" and result["after"] == plan["xml_sha256"]
    for expected, actual in zip(plan["fixtures"], result["fixtures"], strict=True):
        doc = yaml.safe_load((ROOT / f"rules/metadata/wazuh-{expected['rule']}.yml").read_bytes())
        assert any(hashlib.sha256(t["log"].encode()).hexdigest() == expected["input_sha256"]
                   for t in doc["tests"] if "log" in t)
        assert actual["rule"] == expected["rule"] and actual["state"] == expected["state"]
        assert actual["revision"] == plan["revision"]
