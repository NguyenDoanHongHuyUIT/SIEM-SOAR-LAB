"""Human decisions: shared by the Slack callback Lambda and the soarctl CLI (same guards for both)."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from siemsoar import aws
from siemsoar.decision import playbooks, review
from siemsoar.states import Status
from siemsoar.storage.store import CaseStore, InvalidTransition, TokenError
from siemsoar.util import iso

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

    reference = (detail or {}).get("investigation")
    if reference and reference.get("review_key") != playbooks.review_key(case):
        raise DecisionRejected("case changed during review, refresh the investigation")
    if not store.has_open_token(case_id, gate):
        raise DecisionRejected("no pending approval for this case (already decided or expired)")

    if gate == "approval":
        if case.get("sample"):
            plan = "none"
        if decision not in APPROVAL_DECISIONS:
            raise DecisionRejected(f"unknown decision {decision!r}")
        if decision in APPROVING and (playbooks.assist_only()
                                      or (case.get("decision_trace") or {}).get("response_mode") == "assist_only"):
            raise DecisionRejected("investigation only, containment disabled")
        if decision in APPROVING and plan == "none":
            raise DecisionRejected("no response plan for this case; use acknowledge")
        if decision in APPROVING and decision not in playbooks.approvals(plan):
            if decision == "approve_and_stop":
                raise DecisionRejected("approve_and_stop is only for an instance isolation; use approve")
            raise DecisionRejected("unsupported playbook approval")
        if review.required(case) and (decision in APPROVING or (reference or {}).get("assessment") is not None):
            if channel != "cli" or not review.valid(case, reference, reason, decision):
                raise DecisionRejected("requires an eligible rule, verified investigation, analyst assessment and reason via CLI")
        if decision in APPROVING and case.get("decision_trace"):
            selected = playbooks.binding(case["response_plan"])
            if not selected or selected != case["decision_trace"].get("playbook"):
                raise DecisionRejected("playbook changed or missing, review the case again")
        if decision == "acknowledge" and plan != "none" and not review.required(case):
            raise DecisionRejected("this case has a response plan; use approve or dismiss")
        target = APPROVAL_DECISIONS[decision]
        # the reason is written with the status (one conditional write), before the workflow can notify the dismissal
        attrs = {"fp_reason": reason} if reason and decision == "dismiss" else {}
        if decision in APPROVING:
            if review.required(case):
                attrs["approval_rationale"] = reason
            attrs["approval_decision"] = decision  # written with the status: which of the approve variants was taken
        if reference:
            attrs["approval_investigation"] = reference
            attrs["expected_alert_count"] = case["alert_count"]
        try:  # conditional on NOTIFIED: the first click wins, later clicks fail here
            store.transition(case_id, target, actor=actor, detail={"channel": channel, "decision": decision},
                             approver=actor, **attrs)
        except InvalidTransition as err:
            # Same decision, token still open: an earlier attempt moved the case but could not reach Step Functions
            # (token was released). Resume it; the single-use token below still lets exactly one delivery through.
            previous = store.get_case(case_id)
            if reference and previous.get("alert_count") != case.get("alert_count"):
                raise DecisionRejected("new alert during review, refresh the investigation") from err
            if decision in APPROVING and review.required(case) and previous.get("approval_rationale") != reason:
                raise DecisionRejected("approval rationale changed during retry") from err
            if (err.current != target or previous.get("approval_investigation") != reference
                    or (decision in APPROVING and previous.get("approval_decision", "approve") != decision)):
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
        from siemsoar.response.notifier import close_card  # late import: notifier pulls the Slack/SNS clients

        close_card(store.get_case(case_id), f"*{decision}* by `{actor}` via {channel}")
    return output
