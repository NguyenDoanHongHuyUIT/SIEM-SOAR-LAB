"""Compile the shared case workflow and its Lambda playbook catalog.

Usage:
  python -m tools.gen_asl            # rewrite the JSON file
  python -m tools.gen_asl --check    # exit 1 if the committed file is stale (used by CI and tests)

`${fn_*}` / `${table_name}` placeholders are substituted by Terraform templatefile().
Single-API-call steps (stop instance, disable key, audit rows) are Step Functions SDK integrations, not Lambdas.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from tools.playbooks import assemble
from tools.playbooks.states import VERIFY_RETRY, info, task, wait_for_decision

OUT = Path(__file__).resolve().parent.parent / "statemachine" / "case_workflow.asl.json"
CATALOG = OUT.parent.parent / "src/lambdas/siemsoar/playbooks.json"


def compile_workflow():
    s: dict[str, dict] = {}
    s["Enrich"] = task("enrich", "enrich", "enrich", "NotifyApproval")
    s["NotifyApproval"] = wait_for_decision("approval", "$.config.approval_timeout", "$.approval",
                                           "ApprovalChoice", "MarkExpired")
    s["ApprovalChoice"] = {"Type": "Choice", "Default": "FailSafe", "Choices": [
        {"Variable": "$.approval.decision", "StringEquals": "approve", "Next": "Preflight"},
        {"Variable": "$.approval.decision", "StringEquals": "approve_and_stop", "Next": "Preflight"},
        {"Variable": "$.approval.decision", "StringEquals": "acknowledge", "Next": "MarkAcknowledged"},
        {"Variable": "$.approval.decision", "StringEquals": "dismiss", "Next": "NotifyDismissed"}]}
    s["MarkAcknowledged"] = task("case_ops", "acknowledged", "ack", "NotifyAcknowledged")
    # the outcome of the human gate is notified too: the SNS email is the audit copy of every decision
    s["NotifyAcknowledged"] = info("acknowledged", "notify_acknowledged", "DoneAcknowledged",
                                   catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error",
                                           "Next": "DoneAcknowledged"}])
    s["DoneAcknowledged"] = {"Type": "Succeed"}
    s["NotifyDismissed"] = info("dismissed", "notify_dismissed", "DoneDismissed",
                                catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error",
                                        "Next": "DoneDismissed"}])
    s["DoneDismissed"] = {"Type": "Succeed"}
    s["MarkExpired"] = task("case_ops", "expire", "expire", "NotifyExpired")
    s["NotifyExpired"] = info("expired", "notify_expired", "DoneExpired",
                              catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error", "Next": "DoneExpired"}])
    s["DoneExpired"] = {"Type": "Succeed"}

    # ---- containment
    s["Preflight"] = task("preflight", "preflight", "preflight", "SaveState")
    s["SaveState"] = task("save_state", "save_state", "save_state", "PlanChoice")
    s["PlanChoice"] = {}
    s["VerifyContainment"] = task("contain", "verify", "verify", "NotifyIsolated", retry=VERIFY_RETRY)
    s["NotifyIsolated"] = info("isolated", "notify_isolated", "WaitRestoreDecision",
                               catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error",
                                       "Next": "WaitRestoreDecision"}])

    # ---- restore (second human gate)
    s["WaitRestoreDecision"] = wait_for_decision("restore", "$.config.restore_timeout", "$.restore_decision",
                                                 "ValidateRestore", "FailSafe")
    s["ValidateRestore"] = task("restore", "validate", "validate_restore", "RestoreAllowed")
    s["RestoreAllowed"] = {"Type": "Choice", "Default": "NotifyBlocked", "Choices": [
        {"Variable": "$.steps.validate_restore.out.ok", "BooleanEquals": True, "Next": "ExecuteRestore"}]}
    s["NotifyBlocked"] = info("blocked", "notify_blocked", "BlockedTerminal",
                              catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error",
                                      "Next": "BlockedTerminal"}])
    s["BlockedTerminal"] = {"Type": "Choice", "Default": "WaitRestoreDecision", "Choices": [
        {"Variable": "$.steps.validate_restore.out.terminal", "BooleanEquals": True, "Next": "SetBlockedError"}]}
    s["SetBlockedError"] = {"Type": "Pass", "ResultPath": "$.error", "Next": "FailSafe", "Result": {
        "Error": "RestoreBlocked", "Cause": "restore validation failed after the maximum number of attempts"}}
    s["ExecuteRestore"] = task("restore", "execute", "execute_restore", "VerifyRestore")
    s["VerifyRestore"] = task("restore", "verify", "verify_restore", "NotifyRestored", retry=VERIFY_RETRY)
    s["NotifyRestored"] = info("restored", "notify_restored", "DoneRestored",
                               catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.notify_error", "Next": "DoneRestored"}])
    s["DoneRestored"] = {"Type": "Succeed"}

    # ---- fail safe: keep the safe state reached, alert humans, fail the execution (CloudWatch alarm)
    s["FailSafe"] = task("case_ops", "fail_safe", "fail_safe", "CaseFailed",
                         catch=[{"ErrorEquals": ["States.ALL"], "ResultPath": "$.fail_safe_error", "Next": "CaseFailed"}])
    s["CaseFailed"] = {"Type": "Fail", "Error": "CaseFailedSafe",
                       "Cause": "Workflow failed; the last safe state was kept and operators were alerted"}
    workflow = {"Comment": "SIEM/SOAR case workflow: enrich -> approve -> contain -> verify -> restore (generated by "
                           "tools/gen_asl.py)", "StartAt": "Enrich", "TimeoutSeconds": 1209600, "States": s}
    return assemble(workflow)


def build() -> dict:
    return compile_workflow()[0]


def render() -> str:
    return json.dumps(build(), indent=2) + "\n"


def main(argv: list[str]) -> int:
    workflow, catalog = compile_workflow()
    for path, data in ((OUT, workflow), (CATALOG, catalog)):
        text = json.dumps(data, indent=2) + "\n"
        if "--check" in argv:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                print(f"{path} is stale: run `python -m tools.gen_asl`", file=sys.stderr)
                return 1
        else:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
