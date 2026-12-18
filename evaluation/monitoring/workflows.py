"""Read-only reconciliation of the case table and Standard workflow executions."""
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError
from siemsoar.states import TERMINAL, Status

CASE_ID = re.compile(r"C-\d{8}T\d{6}-[0-9a-f]{6}")
READ_ERRORS = (BotoCoreError, ClientError, KeyError, TypeError, ValueError, OverflowError)
GATES = {"NotifyApproval": "approval", "WaitRestoreDecision": "restore"}


def _current_task(client, arn, now):
    """Only inspect the newest task attempt. An older attempt's timeout cannot time the current one."""
    try:
        events = client.get_execution_history(executionArn=arn, reverseOrder=True, includeExecutionData=False,
                                              maxResults=50)["events"]
        started = timeout = None
        for event in events:
            kind = event["type"]
            if kind == "TaskStateEntered":
                name = event["stateEnteredEventDetails"]["name"]
                if name not in GATES:
                    return {"state": "other_task"}
                result = {"state": "gate_deadline_unknown", "gate": GATES[name]}
                if (isinstance(started, datetime) and started.utcoffset() is not None
                        and type(timeout) is int and timeout > 0):
                    deadline = started + timedelta(seconds=timeout)
                    result.update(state="deadline_elapsed" if now >= deadline else "within_deadline",
                                  started_at=started.isoformat(), timeout_seconds=timeout,
                                  deadline=deadline.isoformat())
                return result
            if kind == "TaskStarted":
                if started is not None or timeout is not None:
                    break
                started = event["timestamp"]
            elif kind == "TaskScheduled":
                if timeout is not None:
                    break
                timeout = event["taskScheduledEventDetails"].get("timeoutInSeconds")
            elif kind not in {"TaskSubmitted"}:
                break
        return {"state": "unresolved"}
    except READ_ERRORS:
        return {"state": "unavailable"}


def _inventory(client, prefix):
    machines = client.get_paginator("list_state_machines").paginate()
    matches = [s for page in machines for s in page["stateMachines"]
               if s["name"] == f"{prefix}-case-workflow"]
    if len(matches) != 1:
        return None, []
    machine = matches[0]["stateMachineArn"]
    pages = client.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return machine, [e for page in pages for e in page["executions"]]


def _recovery(case):
    """Report the recorded checks only. A manual action or timestamp alone proves no recovery."""
    attempts = [a.get("detail") or {} for a in case.get("audit") or [] if a.get("action") == "manual_recovery"]
    expected = (case.get("pre_action_state_ref") or {}).get("sha256")
    counts = Counter()
    for attempt in attempts:
        digest = attempt.get("evidence_sha256")
        if digest and expected and digest != expected:
            counts["digest_conflict"] += 1
        elif attempt.get("verified") is False:
            counts["verification_failed"] += 1
        elif (attempt.get("verified") is True and isinstance(expected, str)
              and re.fullmatch("[0-9a-f]{64}", expected) and expected == digest):
            counts["verified_with_matching_reference"] += 1
        else:
            counts["unverified"] += 1
    return {"manual_records": len(attempts), "record_checks": counts,
            "timestamp_recorded": bool(case.get("manual_recovery_at")),
            "safe_state_recorded": bool(case.get("safe_state")), "live_resource_checked": False}


def reconcile(client, prefix, cases, now=None):
    """Do not infer lost events from absent history or expose ARNs, inputs, tokens or AWS errors."""
    now = now or datetime.now(UTC)
    try:
        machine, executions = _inventory(client, prefix)
    except READ_ERRORS:
        return {"inventory": "unavailable", "cases": len(cases), "executions": None}
    if not machine:
        return {"inventory": "machine_not_found", "cases": len(cases), "executions": None}
    by_name, rows = defaultdict(list), []
    for execution in executions:
        by_name[execution["name"]].append(execution)
    ids = Counter(c["case_id"] for c in cases)
    for case in sorted(cases, key=lambda c: c["case_id"]):
        cid = case["case_id"]
        status = case.get("status")
        row = {"case_id": cid, "case_status": status, "execution_status": None, "findings": []}
        rows.append(row)
        flags = row["findings"]
        recorded = case.get("execution_arn")
        if status == Status.FAILED:
            row["recovery"] = _recovery(case)
        if not recorded:
            flags.append("missing_execution_reference")
        if status not in set(Status):
            flags.append("unknown_case_status")
        matches = by_name.get(cid, [])
        if not matches:
            flags.append("history_not_observed")
            continue
        if len(matches) != 1 or ids[cid] != 1:
            flags.append("ambiguous_identity")
            continue
        execution = matches[0]
        arn = execution["executionArn"]
        if (execution["stateMachineArn"] != machine or (recorded and recorded != arn)
                or arn != machine.replace(":stateMachine:", ":execution:") + ":" + cid):
            flags.append("execution_reference_conflict")
            continue
        state = execution["status"]
        row["execution_status"] = state
        if state == "RUNNING":
            if status in TERMINAL:
                flags.append("running_with_terminal_case")
            task = _current_task(client, arn, now)
            row["task"] = task
            if task["state"] in {"deadline_elapsed", "gate_deadline_unknown", "unavailable", "unresolved"}:
                flags.append("task_" + task["state"])
        elif state in {"FAILED", "ABORTED", "TIMED_OUT", "SUCCEEDED"}:
            if status not in TERMINAL:
                flags.append("closed_with_open_case")
            if state != "SUCCEEDED":
                flags.append("execution_" + state.lower())
            if status in TERMINAL and ((state == "SUCCEEDED" and status == Status.FAILED)
                                       or (state != "SUCCEEDED" and status != Status.FAILED)):
                flags.append("outcome_conflict")
        else:
            flags.append("unknown_execution_status")
    unmatched = [{"case_id": name if CASE_ID.fullmatch(name) else None, "execution_status": e["status"]}
                 for name in sorted(by_name) if name not in ids for e in by_name[name]]
    return {"inventory": "observed", "checked_at": now.isoformat(), "cases": len(cases),
            "executions": len(executions), "unmatched_executions": unmatched,
            "finding_counts": Counter(flag for row in rows for flag in row["findings"]),
            "execution_counts": Counter(e["status"] for e in executions), "rows": rows}
