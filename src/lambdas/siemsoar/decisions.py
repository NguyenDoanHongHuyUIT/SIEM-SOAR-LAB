"""Human decisions: shared by the Slack callback Lambda and the soarctl CLI (same guards for both)."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from . import aws
from .states import Status
from .store import CaseStore, InvalidTransition, TokenError
from .util import iso

APPROVAL_DECISIONS = {"approve": Status.APPROVED, "approve_and_stop": Status.APPROVED, "dismiss": Status.DISMISSED,
                      "acknowledge": Status.ACKNOWLEDGED}
APPROVING = {d for d, status in APPROVAL_DECISIONS.items() if status == Status.APPROVED}
RESTORE_DECISIONS = {"restore_tp", "restore_fp"}


class DecisionRejected(Exception):
    """Business-rule rejection (wrong state, double click, plan mismatch). Message is user-safe."""


def reviewed(case: dict) -> bool:
    return (case.get("status") in {"DISMISSED", "ACKNOWLEDGED", "RESTORED"}
            and str(case.get("approver") or "").startswith(("slack:", "cli:"))
            and not any(case.get(k) for k in ("sample", "dry_run", "run_id", "decided_by_assistant"))
            and not any((e.get("detail") or {}).get("dry_run") is True for e in case.get("audit") or []))


def apply_decision(store: CaseStore, case_id: str, gate: str, decision: str, actor: str,
                   channel: str = "slack", detail: dict | None = None, reason: str | None = None,
                   update_card: bool = True) -> dict:
    """`reason`: optional free text (why a false positive), kept in the audit and, for dismiss / restore_fp, on the case
    as `fp_reason` (fed to `soarctl feedback`). `update_card=False`: the caller replaces the Slack card itself (the Slack
    callback does, after it has answered Slack), so no chat.update call delays that answer."""
    reason = (reason or "").strip()[:200] or None
    case = store.get_case(case_id)
    plan = case.get("response_plan", {}).get("type", "none")

    if not store.has_open_token(case_id, gate):
        raise DecisionRejected("no pending approval for this case (already decided or expired)")

    if gate == "approval":
        if case.get("sample"):
            plan = "none"
        if decision not in APPROVAL_DECISIONS:
            raise DecisionRejected(f"unknown decision {decision!r}")
        if decision in APPROVING and plan == "none":
            raise DecisionRejected("no response plan for this case; use acknowledge")
        if decision == "approve_and_stop" and plan != "ec2_isolate":
            raise DecisionRejected("approve_and_stop is only for an instance isolation; use approve")
        if decision == "acknowledge" and plan != "none":
            raise DecisionRejected("this case has a response plan; use approve or dismiss")
        target = APPROVAL_DECISIONS[decision]
        # the reason is written with the status (one conditional write), before the workflow can notify the dismissal
        attrs = {"fp_reason": reason} if reason and decision == "dismiss" else {}
        if decision in APPROVING:
            attrs["approval_decision"] = decision  # written with the status: which of the approve variants was taken
        try:  # conditional on NOTIFIED: the first click wins, later clicks fail here
            store.transition(case_id, target, actor=actor, detail={"channel": channel, "decision": decision},
                             approver=actor, **attrs)
        except InvalidTransition as err:
            # Same decision, token still open: an earlier attempt moved the case but could not reach Step Functions
            # (token was released). Resume it; the single-use token below still lets exactly one delivery through.
            if err.current != target or (decision in APPROVING and
                                         store.get_case(case_id).get("approval_decision", "approve") != decision):
                raise DecisionRejected(f"already handled (status {err.current})") from err
    elif gate == "restore":
        if decision not in RESTORE_DECISIONS:
            raise DecisionRejected(f"unknown decision {decision!r}")
        if case["status"] != Status.ISOLATED:
            raise DecisionRejected(f"case is {case['status']}, restore needs ISOLATED")
    else:
        raise DecisionRejected(f"unknown gate {gate!r}")

    try:
        token = store.consume_token(case_id, gate)
    except TokenError as err:
        raise DecisionRejected(f"approval token unavailable: {type(err).__name__}") from err

    output = {"decision": decision, "actor": actor, "channel": channel, "decided_at": iso()}
    try:
        aws.client("stepfunctions").send_task_success(taskToken=token, output=json.dumps(output))
    except ClientError as err:
        code = err.response["Error"]["Code"]
        if code not in {"TaskTimedOut", "InvalidToken", "TaskDoesNotExist"}:
            store.release_token(case_id, gate)  # transient: allow a retry
        raise DecisionRejected(f"workflow no longer waiting ({code})") from err
    if reason and decision == "restore_fp":
        store.update_case(case_id, fp_reason=reason)
    store.audit(case_id, f"decision:{gate}:{decision}", actor,
                {"channel": channel, **({"reason": reason} if reason else {}), **(detail or {})})
    if update_card:
        from .notifier import close_card  # late import: notifier pulls the Slack/SNS clients

        close_card(store.get_case(case_id), f"*{decision}* by `{actor}` via {channel}")
    return output
