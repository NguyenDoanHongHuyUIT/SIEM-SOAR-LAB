"""Project only trace metadata. Never copy raw audit details, identities, keys or resource IDs."""
from collections import defaultdict

from siemsoar.util import from_ddb


def read_history(table):
    """One paginated read for the case, audit and run rows. No task tokens."""
    cases, runs, audits = [], [], defaultdict(list)
    request = {
        "FilterExpression": ("(begins_with(pk, :case) AND (sk = :meta OR begins_with(sk, :audit))) OR "
                             "(begins_with(pk, :run) AND sk = :meta)"),
        "ExpressionAttributeValues": {":case": "CASE#", ":run": "RUN#", ":meta": "META", ":audit": "AUDIT#"},
    }
    while True:
        page = table.scan(**request)
        for row in from_ddb(page["Items"]):
            if row["pk"].startswith("RUN#"):
                runs.append(row)
            elif row["sk"] == "META":
                cases.append(row)
            else:
                audits[row["pk"]].append(row)
        if not page.get("LastEvaluatedKey"):
            break
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    for case in cases:
        case["audit"] = sorted(audits[case["pk"]], key=lambda row: row["sk"])
    return cases, runs


def recovery(case, history, dry):
    """Distinguish a recorded verification at restore time from a current resource health check."""
    events = [a.get("detail") or {} for a in history if a.get("action") in {"restore:verify", "status:RESTORED"}]
    markers = [case.get("restore_verification"), *(e.get("verification") for e in events)]
    if not (events or any(markers) or case.get("restoring_at") or case["status"] in {"RESTORED", "RESTORING"}):
        return None
    if dry or "dry_run" in markers or any(e.get("dry_run") is True for e in events):
        return "simulation"
    if any(e.get("verified") is False for e in events) or any(m not in (None, "ok") for m in markers):
        return "conflict"
    if case["status"] != "RESTORED":
        return "incomplete"
    if "ok" in markers:
        return "verified"
    if any(e.get("verified") is True for e in events) and (
            case.get("dry_run") is False or any(e.get("dry_run") is False for e in events)):
        return "legacy"
    return "unknown"


def trace(case, dry):
    history = case.get("audit") or []
    origin = case.get("origin") or {}
    note = case.get("plan_note") or ""
    scope = None
    if case.get("resource_exists") is False:
        scope = "Không tìm thấy tài nguyên"
    elif note.startswith("agent could not"):
        scope = "Không xác định được duy nhất một EC2"
    elif note.startswith("instance carries"):
        scope = "Tài nguyên được bảo vệ"
    elif note.startswith(("instance is not in zone", "IAM user ")):
        scope = "Ngoài phạm vi cho phép"
    elif note:
        scope = "Có ghi chú kiểm tra phạm vi trong hồ sơ"
    timeline = []
    for event in history:
        detail = event.get("detail") or {}
        actor = str(event.get("actor") or "")
        role = ("Mô phỏng" if actor.startswith("sim:") else "Hệ thống" if actor == "system"
                else "Có định danh" if actor else "Chưa rõ")
        timeline.append({"time": event.get("ts"), "action": event.get("action"), "role": role,
                         "channel": detail.get("channel") if detail.get("channel") in ("slack", "cli") else None})
    return {"timeline": timeline, "recovery": recovery(case, history, dry), "scope": scope,
            "basis": origin.get("basis"), "criticality": (case.get("enrichment") or {}).get("criticality"),
            "policy": origin.get("policy_sha256"), "revision": origin.get("rule_revision"),
            "alerts": case.get("alert_count", 1),
            "history_matches": (1 + sum(e["action"] == "alert_deduplicated" for e in timeline)
                                == case.get("alert_count", 1)) if any(e["action"] == "case_created" for e in timeline) else None}
