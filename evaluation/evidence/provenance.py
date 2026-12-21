"""Project only trace metadata. Never copy raw audit details, identities, keys or resource IDs."""
import hashlib
import os
from collections import Counter, defaultdict

from siemsoar.util import from_ddb


def live_history(prefix=None):
    """Resolve the requested table once. Preserve explicit environment overrides."""
    from siemsoar.storage.store import CaseStore
    table = os.getenv("CASES_TABLE") or (f"{prefix}-cases" if prefix is not None else None)
    return read_history(CaseStore(table).table)


def read_history(table, *, run_target=None):
    """One paginated read for the case, audit and run rows. No task tokens."""
    cases, runs, audits = [], [], defaultdict(list)
    commitments = {}
    request = {
        "FilterExpression": ("(begins_with(pk, :case) AND (sk = :meta OR begins_with(sk, :audit))) OR "
                             "(begins_with(pk, :run) AND sk IN (:meta, :plan))"),
        "ExpressionAttributeValues": {":case": "CASE#", ":run": "RUN#", ":meta": "META", ":plan": "EXPECTATION",
                                      ":audit": "AUDIT#"},
    }
    if run_target is not None:
        fields = ("pk", "sk", "run_id", "target", "scenario", "kind", "malicious", "canary", "sample",
                  "expect", "techniques", "evaluation_scope", "recorded_at", "started_at", "ended_at",
                  "settle_seconds", "execution_error", "observation_error", "siem_alerts")
        names = {f"#f{i}": field for i, field in enumerate(fields)}
        request = {
            "FilterExpression": "begins_with(pk, :run) AND (sk = :plan OR (sk = :meta AND #target = :target))",
            "ExpressionAttributeValues": {":run": "RUN#", ":meta": "META", ":plan": "EXPECTATION", ":target": run_target},
            "ProjectionExpression": ", ".join(names),
            "ExpressionAttributeNames": {**names, "#target": "target"},
            "ConsistentRead": True,
        }
    while True:
        page = table.scan(**request)
        for row in from_ddb(page["Items"]):
            if row["pk"].startswith("RUN#"):
                if row["sk"] == "EXPECTATION":
                    commitments[row["pk"]] = row
                else:
                    runs.append(row)
            elif row["sk"] == "META":
                cases.append(row)
            else:
                audits[row["pk"]].append(row)
        if not page.get("LastEvaluatedKey"):
            break
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    for run in runs:
        run["predeclared"] = commitments.get(run["pk"])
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


def alert_link(record, check):
    origin = record.get("origin") or {}
    source = record.get("source") or origin.get("source")
    delivery = origin.get("delivery_id")
    fingerprint = hashlib.sha256(f"{source}:{delivery}".encode()).hexdigest() if source and delivery else None
    check = check or {}
    if check.get("time_mismatch") or check.get("state", "").endswith("_mismatch"):
        state = "conflict"
    elif (fingerprint and check.get("state") == "match" and check.get("versioned")
          and check.get("digest_verified")):
        state = "verified"
    else:
        state = "unknown"
    return {"delivery_hash": fingerprint, "integrity": state, "source": source,
            "rule_id": record.get("rule_id") or origin.get("rule_id"), "event_time": record.get("event_time"),
            "title": record.get("title") or origin.get("title")}


def lineage(case):
    opening = alert_link(case, case.get("source_check"))
    links = [opening]
    for event in case.get("audit") or []:
        if event.get("action") == "alert_deduplicated":
            links.append(alert_link(event.get("detail") or {}, event.get("source_check")))
    ids = Counter(link["delivery_hash"] for link in links if link["delivery_hash"])
    for link in links:
        if ids[link["delivery_hash"]] > 1:
            link["integrity"] = "duplicate"
    counts = Counter(link["integrity"] for link in links)
    total = case.get("alert_count", 1)
    starts = sum(e.get("action") == "case_created" for e in case.get("audit") or [])
    mismatch = len(links) != total or starts > 1 or bool(counts["duplicate"] or counts["conflict"])
    verified = starts == 1 and counts["verified"] == total
    state = "conflict" if mismatch else "verified" if verified else "unknown"
    return {"state": state, "verified": counts["verified"], "links": links}


def trace(case, dry):
    history = case.get("audit") or []
    origin = case.get("origin") or {}
    timeline = []
    chain = lineage(case)
    merged = iter(chain["links"][1:])
    for event in history:
        detail = event.get("detail") or {}
        actor = str(event.get("actor") or "")
        role = ("Mô phỏng" if actor.startswith("sim:") else "Hệ thống" if actor == "system"
                else "Có định danh" if actor else "Chưa rõ")
        channels = [name for key, name in (("slack", "slack"), ("sns", "sns")) if detail.get(key) is True]
        link = None
        if event.get("action") == "case_created":
            link = chain["links"][0]
        elif event.get("action") == "alert_deduplicated":
            link = next(merged)
        timeline.append({"link": link, "time": event.get("ts"), "action": event.get("action"), "role": role,
                         "sent": channels if str(event.get("action")).startswith("notified:") else [],
                         "channel": detail.get("channel") if detail.get("channel") in ("slack", "cli") else None})
    return {"lineage": chain, "timeline": timeline, "recovery": recovery(case, history, dry),
            "resource_exists": case.get("resource_exists"),
            "basis": origin.get("basis"), "criticality": (case.get("enrichment") or {}).get("criticality"),
            "policy": origin.get("policy_sha256"), "revision": origin.get("rule_revision"),
            "alerts": case.get("alert_count", 1),
            "history_matches": (1 + sum(e["action"] == "alert_deduplicated" for e in timeline)
                                == case.get("alert_count", 1)) if any(e["action"] == "case_created" for e in timeline) else None}
