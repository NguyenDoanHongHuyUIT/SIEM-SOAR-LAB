"""Compare observations against prior lab commitments. No inference of intent or authorization."""
import re
from datetime import datetime

from siemsoar.detection.entities import fingerprint

from evaluation.metrics.trials import expectation_state


def _time(value):
    try:
        stamp = datetime.fromisoformat(value)
        return stamp if stamp.utcoffset() is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _overlap(run, event, origin):
    start, end = _time(run.get("started_at")), _time(run.get("ended_at"))
    if not isinstance(run.get("predeclared"), dict) or not isinstance(run.get("run_id"), str):
        return None
    marker = origin["entity"].get("run_hash")
    if marker and marker != fingerprint("run", run["run_id"]):
        return None
    committed = _time(run["predeclared"].get("recorded_at"))
    seconds = run.get("settle_seconds")
    if (not start or not end or not committed or committed > start or start > end
            or type(seconds) is not int or seconds < 0 or event < start
            or (event - end).total_seconds() > seconds or expectation_state(run) != "predeclared"):
        return None
    if not any(isinstance(e, dict) and e.get("source") == origin["source"] and e.get("rule_id") == origin["rule_id"]
               for e in run["expect"]):
        return None
    alerts = run.get("siem_alerts")
    recorded = None
    if isinstance(alerts, list) and not run.get("observation_error"):
        recorded = any(isinstance(a, dict) and a.get("rule_id") == origin["rule_id"] and _time(a.get("timestamp")) == event
                       for a in alerts)
    return {"run_id": run["run_id"], "recorded_at": run["predeclared"]["recorded_at"],
            "started_at": run["started_at"], "ended_at": run["ended_at"], "settle_seconds": seconds,
            "declared_malicious": run["malicious"], "execution_error": bool(run.get("execution_error")),
            "siem_timestamp_match": recorded, "evaluation_scope": run.get("evaluation_scope", "detection")}


def activity_context(case, runs):
    """Keep each opening and merged delivery separate, including failed and ambiguous trials."""
    target = case.get("resource_id")
    opening = case.get("origin") or {}
    entity = opening.get("entity") or {}
    events = [case] + [row.get("detail") or {} for row in case.get("audit") or []
                       if row.get("action") == "alert_deduplicated"]
    result = {"necessity": "unassessed", "authorization": "unknown", "deliveries": []}
    for index, event in enumerate(events):
        origin = event.get("origin") or {}
        subject = origin.get("entity") or {}
        stamp = _time(event.get("event_time"))
        row = {"index": index, "source_time": event.get("event_time"), "candidates": []}
        result["deliveries"].append(row)
        if (runs is None or not stamp or case.get("sample") is not False
                or not isinstance(target, str) or not re.fullmatch("i-(?:[a-f0-9]{8}|[a-f0-9]{17})", target)
                or subject.get("state") != "resolved" or not entity.get("entity_hash")
                or subject.get("entity_hash") != entity["entity_hash"] or origin.get("run_id_conflict")
                or origin.get("source") not in ("wazuh", "suricata") or not origin.get("rule_id")):
            row["state"] = "unavailable"
            continue
        for run in runs:
            if run.get("target") != target or run.get("sample") or run.get("canary"):
                continue
            match = _overlap(run, stamp, origin)
            if match:
                row["candidates"].append(match)
        row["candidates"].sort(key=lambda match: match["run_id"])
        n = len(row["candidates"])
        row["state"] = "ambiguous" if n > 1 else "overlap" if n else "no_overlap"
    return result
