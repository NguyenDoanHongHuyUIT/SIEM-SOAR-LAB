from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from handlers import dispatch as handler
from siemsoar import dispatch, pipeline
from siemsoar.config import settings
from siemsoar.schema import normalize_event

from tests.fixtures.events import guardduty_instance


def pending(store):
    alert = normalize_event(guardduty_instance())
    with pytest.raises(TimeoutError):
        pipeline.ingest(alert, store, start=Mock(side_effect=TimeoutError))
    case, = store.list_cases()
    cid = case["case_id"]
    machine = settings().state_machine_arn
    arn = machine.replace(":stateMachine:", ":execution:") + ":" + cid
    request = dispatch.intent(cid, settings())
    api = Mock()
    api.start_execution.return_value = {"executionArn": arn}
    api.describe_execution.return_value = {"executionArn": arn, "name": cid, "stateMachineArn": machine,
                                           "input": request["payload"], "status": "SUCCEEDED"}
    return cid, api, request


def missing(api):
    api.describe_execution.side_effect = ClientError({"Error": {"Code": "ExecutionDoesNotExist"}}, "DescribeExecution")


def test_pending_is_resubmitted_only_once(store, monkeypatch):
    cid, api, request = pending(store)
    missing(api)
    monkeypatch.setattr(handler.aws, "client", lambda _: api)
    event = {"Records": [{"eventName": "INSERT", "eventSource": "aws:dynamodb",
                          "dynamodb": {"Keys": {"pk": {"S": "DISPATCH#" + cid}, "sk": {"S": "DISPATCH"}}}}]}
    assert handler.handler(event) == ["submitted"]
    assert handler.handler(event) == ["confirmed"]
    api.start_execution.assert_called_once_with(stateMachineArn=request["machine"], name=cid, input=request["payload"])
    event["Records"][0]["eventName"] = "REMOVE"
    assert handler.handler(event) == []


def test_timeout_after_acceptance_reconciles_without_restart(store):
    cid, api, _ = pending(store)
    assert dispatch.recover(store, api, cid) == "reconciled"
    assert store.get_case(cid)["execution_arn"] == api.describe_execution.return_value["executionArn"]
    api.start_execution.assert_not_called()


@pytest.mark.parametrize("conflict", ["config", "wrong_input", "expired", "closed", "access_denied"])
def test_uncertainty_does_not_authorize_restart(store, monkeypatch, conflict):
    cid, api, _ = pending(store)
    if conflict == "config":
        monkeypatch.setenv("APPROVAL_TIMEOUT_SECONDS", "101")
    elif conflict == "wrong_input":
        api.describe_execution.return_value["input"] = "{}"
    elif conflict == "expired":
        monkeypatch.setattr(dispatch, "epoch", lambda: 10**11)
    elif conflict == "closed":
        store.update_case(cid, status="FAILED")
        missing(api)
    else:
        api.describe_execution.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeExecution")
    with pytest.raises((ClientError, ValueError)):
        dispatch.recover(store, api, cid)
    api.start_execution.assert_not_called()
    assert not store.get_case(cid).get("execution_arn")
