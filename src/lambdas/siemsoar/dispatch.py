"""Durable intent for one Standard execution per new case. No decision or response actions."""
import json
import re

from botocore.exceptions import ClientError

from .config import settings
from .explanation import policy_digest
from .playbooks import revision
from .util import epoch, iso


def intent(cid, cfg):
    # Preserve the actual string. Equivalent JSON with different whitespace is not the same execution input.
    payload = json.dumps({"case_id": cid, "config": cfg.workflow_config()}, sort_keys=True, separators=(",", ":"))
    return {"pk": f"DISPATCH#{cid}", "sk": "DISPATCH", "payload": payload, "workflow_sha256": revision(),
            "policy_sha256": policy_digest(), "machine": cfg.state_machine_arn, "expires": epoch() + 3600,
            "ttl": epoch() + 86400}


def confirm(store, cid, arn):
    store.table.update_item(
        Key={"pk": f"CASE#{cid}", "sk": "META"},
        UpdateExpression="SET execution_arn = :arn, dispatch_confirmed_at = if_not_exists(dispatch_confirmed_at, :ts)",
        ConditionExpression="attribute_exists(pk) AND (attribute_not_exists(execution_arn) OR execution_arn = :arn)",
        ExpressionAttributeValues={":arn": arn, ":ts": iso()})


def recover(store, client, cid):
    if not re.fullmatch(r"C-\d{8}T\d{6}-[0-9a-f]{6}", cid):
        raise ValueError("unexpected case id")
    case = store.get_case(cid)
    if case.get("execution_arn"):
        return "confirmed"
    item = store.table.get_item(Key={"pk": f"DISPATCH#{cid}", "sk": "DISPATCH"}, ConsistentRead=True)["Item"]
    cfg = settings()
    expected = intent(cid, cfg)
    if (not cfg.state_machine_arn or case.get("case_id") != cid or item["expires"] <= epoch()
            or any(item.get(k) != expected[k] for k in ("machine", "payload", "workflow_sha256", "policy_sha256"))
            or (case.get("origin") or {}).get("policy_sha256") != item["policy_sha256"]):
        raise ValueError("stale or inconsistent dispatch")
    machine = cfg.state_machine_arn
    arn = machine.replace(":stateMachine:", ":execution:") + ":" + cid
    try:
        previous = client.describe_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist" or case["status"] != "NEW":
            raise
        execution = client.start_execution(stateMachineArn=machine, name=cid, input=item["payload"])
        if execution["executionArn"] != arn:
            raise ValueError("unexpected execution reference") from exc
        result = "submitted"
    else:
        if (previous.get("input") != item["payload"] or previous.get("stateMachineArn") != machine
                or previous.get("name") != cid or previous.get("executionArn") != arn):
            raise ValueError("existing execution does not match")
        result = "reconciled"
    confirm(store, cid, arn)
    return result
