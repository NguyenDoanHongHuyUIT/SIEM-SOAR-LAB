"""Replay local synthetic Enrich outputs on the deployed ASL. No Lambda invocation or callback."""
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest

from evaluation import ROOT


@pytest.mark.real_aws
@pytest.mark.skipif(not os.getenv("DEPLOYED_CONTEXT_INPUT"), reason="requires synthetic workflow outputs and AWS")
def test_deployed_context():
    from siemsoar.analysis import triage

    raw = (ROOT / "lab/context-trial-v2.json").read_bytes()
    trial = json.loads(Path(os.environ["DEPLOYED_CONTEXT_INPUT"]).read_bytes())
    assert trial["plan_sha256"] == hashlib.sha256(raw).hexdigest()
    assert trial["logic_sha256"] == triage.LOGIC
    assert trial["scope"] == "synthetic_workflow_only"
    client = boto3.client("stepfunctions")
    arn = next(m["stateMachineArn"] for page in client.get_paginator("list_state_machines").paginate()
               for m in page["stateMachines"] if m["name"] == "siemsoar-case-workflow")
    definition = client.describe_state_machine(stateMachineArn=arn)["definition"]
    paths = {}

    for row, expected in zip(trial["results"], json.loads(raw)["expected"], strict=True):
        assert {k: row[k] for k in expected} == expected
        source = row["source"]
        data = {"case_id": "fixture-" + source, "config": {"approval_timeout": 60}, "steps": {}}
        # Lambda's API models Payload as a blob. ASL receives a decoded object.
        first = client.test_state(definition=definition, stateName="Enrich", input=json.dumps(data),
                                  mock={"result": json.dumps({"Payload": row["enrich"]}), "fieldValidationMode": "NONE"})
        assert first["status"] == "SUCCEEDED" and first["nextState"] == "NotifyApproval"
        assert json.loads(first["output"])["steps"]["enrich"]["out"] == row["enrich"]
        expire = source == "guardduty"
        callback = ({"errorOutput": {"error": "States.Timeout", "cause": "fixture"}} if expire
                    else {"result": json.dumps({"decision": "acknowledge"})})
        gate = client.test_state(definition=definition, stateName="NotifyApproval", input=first["output"],
                                 context=json.dumps({"Task": {"Token": "fixture"}}), mock=callback)
        path = ["Enrich", first["nextState"], gate["nextState"]]
        if expire:
            assert gate["status"] == "CAUGHT_ERROR" and path[-1] == "MarkExpired"
        else:
            assert gate["status"] == "SUCCEEDED" and path[-1] == "ApprovalChoice"
            assert json.loads(definition)["States"]["ApprovalChoice"]["Type"] == "Choice"
            choice = client.test_state(definition=definition, stateName="ApprovalChoice", input=gate["output"])
            assert choice["nextState"] == "MarkAcknowledged"
            path.append(choice["nextState"])
        paths[source] = path

    if target := os.getenv("DEPLOYED_CONTEXT_REPORT"):
        with Path(target).open("x", encoding="utf8", newline="\n") as stream:
            json.dump({"scope": "aws_test_state_mocked_tasks", "checked": datetime.now(UTC).isoformat(),
                       "definition_sha256": hashlib.sha256(definition.encode()).hexdigest(),
                       "trial": trial["started"], "plan_sha256": trial["plan_sha256"], "logic_sha256": triage.LOGIC,
                       "paths": paths}, stream, indent=2)
            stream.write("\n")
