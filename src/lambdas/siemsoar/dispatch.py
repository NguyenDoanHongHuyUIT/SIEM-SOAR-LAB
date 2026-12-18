"""Durable intent for one Standard execution per new case. No decision or response actions."""
import json
import re

from botocore.exceptions import ClientError

from siemsoar.config import settings
from siemsoar.decision.playbooks import revision
from siemsoar.decision.policy import policy_digest
from siemsoar.util import epoch


def intent(cid, cfg):
    # Preserve the actual string. Equivalent JSON with different whitespace is not the same execution input.
    payload = json.dumps({"case_id": cid, "config": cfg.workflow_config()}, sort_keys=True, separators=(",", ":"))
    return {"pk": f"DISPATCH#{cid}", "sk": "DISPATCH", "payload": payload, "workflow_sha256": revision(),
            "policy_sha256": policy_digest(), "machine": cfg.state_machine_arn, "expires": epoch() + 3600,
            "ttl": epoch() + 86400}


def execution_arn(machine, cid):
    return machine.replace(":stateMachine:", ":execution:") + ":" + cid


def submit(client, cid, request):
    """Send the exact input committed with the opening alert, including frozen operational settings."""
    machine = request["machine"]
    result = client.start_execution(stateMachineArn=machine, name=cid, input=request["payload"])
    expected = execution_arn(machine, cid)
    if result.get("executionArn") != expected:
        raise ValueError("unexpected execution reference")
    return expected


def recover(store, client, cid):
    if not re.fullmatch(r"C-\d{8}T\d{6}-[0-9a-f]{6}", cid):
        raise ValueError("unexpected case id")
    case = store.get_case(cid)
    if case.get("execution_arn"):
        return "confirmed"
    item = store.get_dispatch(cid)
    cfg = settings()
    expected = intent(cid, cfg)
    if (not cfg.state_machine_arn or case.get("case_id") != cid or item["expires"] <= epoch()
            or any(item.get(k) != expected[k] for k in ("machine", "payload", "workflow_sha256", "policy_sha256"))
            or (case.get("origin") or {}).get("policy_sha256") != item["policy_sha256"]):
        raise ValueError("stale or inconsistent dispatch")
    machine = cfg.state_machine_arn
    arn = execution_arn(machine, cid)
    try:
        previous = client.describe_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist" or case["status"] != "NEW":
            raise
        submit(client, cid, item)
        result = "submitted"
    else:
        if (previous.get("input") != item["payload"] or previous.get("stateMachineArn") != machine
                or previous.get("name") != cid or previous.get("executionArn") != arn):
            raise ValueError("existing execution does not match")
        result = "reconciled"
    store.confirm_dispatch(cid, arn)
    return result
