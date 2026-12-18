"""Shared ASL state constructors, retry policies and failure routing."""
LAMBDA_RETRY = [{"ErrorEquals": ["Lambda.ServiceException", "Lambda.AWSLambdaException",
                                 "Lambda.SdkClientException", "Lambda.TooManyRequestsException"],
                 "IntervalSeconds": 2, "MaxAttempts": 4, "BackoffRate": 2.0}]
SDK_RETRY = [{"ErrorEquals": ["States.TaskFailed"], "IntervalSeconds": 2, "MaxAttempts": 3, "BackoffRate": 2.0}]
# The verify steps read right after the writes they check, and EC2 and IAM reads are eventually consistent: AWS says to
# re-run them with exponential backoff (https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html,
# https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html). _verify raises before its transition, so
# a retry is safe. Timing is an operator choice: 155 s in all, which also covers a restarted instance reaching `running`.
VERIFY_RETRY = [{"ErrorEquals": ["VerificationFailed"], "IntervalSeconds": 5, "MaxAttempts": 5, "BackoffRate": 2.0}]
FAIL_CATCH = {"ErrorEquals": ["States.ALL"], "ResultPath": "$.error", "Next": "FailSafe"}


def task(fn: str, op: str, step: str, next_: str, *, catch=None, extra=None, retry=None) -> dict:
    payload = {"op": op, "state.$": "$", **(extra or {})}
    return {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": "${fn_" + fn + "}", "Payload": payload},
        "ResultSelector": {"out.$": "$.Payload"}, "ResultPath": f"$.steps.{step}",
        "Retry": LAMBDA_RETRY + (retry or []), "Catch": catch or [FAIL_CATCH], "Next": next_,
    }


def wait_for_decision(gate: str, timeout_path: str, result_path: str, next_: str, on_timeout: str) -> dict:
    return {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke.waitForTaskToken",
        "Parameters": {"FunctionName": "${fn_notify}", "Payload": {
            "op": "request", "gate": gate, "state.$": "$", "task_token.$": "$$.Task.Token"}},
        "TimeoutSecondsPath": timeout_path, "ResultPath": result_path, "Retry": LAMBDA_RETRY,
        "Catch": [{"ErrorEquals": ["States.Timeout"], "ResultPath": "$.error", "Next": on_timeout}, FAIL_CATCH],
        "Next": next_,
    }


def sdk(service: str, action: str, params: dict, step: str, next_: str) -> dict:
    """Direct AWS SDK integration: no Lambda, native Retry/Catch, IAM sits on the state machine role."""
    return {"Type": "Task", "Resource": f"arn:aws:states:::aws-sdk:{service}:{action}", "Parameters": params,
            "ResultPath": f"$.steps.{step}", "Retry": SDK_RETRY, "Catch": [FAIL_CATCH], "Next": next_}


def case_key() -> dict:
    return {"pk": {"S.$": "States.Format('CASE#{}', $.case_id)"}, "sk": {"S": "META"}}


def ddb_mark(sets: str, values: dict, next_: str) -> dict:
    """dynamodb:updateItem on the case record (conditional on the case existing)."""
    return {"Type": "Task", "Resource": "arn:aws:states:::dynamodb:updateItem", "ResultPath": None,
            "Parameters": {"TableName": "${table_name}", "Key": case_key(), "UpdateExpression": f"SET {sets}, updated_at = :u",
                           "ConditionExpression": "attribute_exists(pk)",
                           "ExpressionAttributeValues": {**values, ":u": {"S.$": "$$.State.EnteredTime"}}},
            "Retry": SDK_RETRY, "Catch": [FAIL_CATCH], "Next": next_}


def audit(action: str, detail: dict, next_: str) -> dict:
    """Append-only audit row (same layout as CaseStore.audit) written by dynamodb:putItem."""
    return {"Type": "Task", "Resource": "arn:aws:states:::dynamodb:putItem", "ResultPath": None,
            "Parameters": {"TableName": "${table_name}", "ConditionExpression": "attribute_not_exists(sk)", "Item": {
                "pk": {"S.$": "States.Format('CASE#{}', $.case_id)"},
                "sk": {"S.$": "States.Format('AUDIT#{}#{}', $$.State.EnteredTime, States.UUID())"},
                "ts": {"S.$": "$$.State.EnteredTime"}, "action": {"S": action}, "actor": {"S": "system"},
                "detail": {"M": detail}}},
            "Retry": SDK_RETRY, "Catch": [FAIL_CATCH], "Next": next_}


def info(kind: str, step: str, next_: str, *, catch=None) -> dict:
    return task("notify", "info", step, next_, catch=catch, extra={"kind": kind})
