"""Find earlier cases in one bounded resource-index page. Never infer authorization or cause."""
from collections import Counter
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError
from siemsoar.analysis import triage
from siemsoar.storage.store import CaseNotFound

from evaluation.evidence.analyst import check_case


def discover(store, focus, bucket, seconds):
    limit = triage.RULE["lookback_minutes"] * 60
    if type(seconds) is not int or not 1 <= seconds <= limit:
        raise ValueError(f"automatic context requires a window between 1 and {limit} seconds")
    excluded = Counter()
    report = {"window_seconds": seconds, "max_rows": triage.RULE["max_rows"], "triage_policy_sha256": triage.DIGEST,
              "state": "not_queried", "excluded": excluded, "included": 0}
    reason = triage.quality(focus)
    if reason == "eligible":
        reason = check_case(focus, bucket)
    report["focus"] = reason
    if reason != "verified":
        return [], report
    end = triage._time(focus["event_time"])
    start = end - timedelta(seconds=seconds)
    report.update(start=start.isoformat(), end=end.isoformat(), created_through=focus["created_at"])
    try:
        history = triage._history(store.table, focus, start, end)
    except triage.ERRORS as exc:
        report.update(state="unavailable", error=type(exc).__name__)
        return [], report
    report["state"] = history["state"]
    excluded.update(history["exclusions"])
    chosen = []
    for candidate in history["rows"]:
        try:
            row = store.get_case(candidate["case_id"])
            if (triage.quality(row) != "eligible" or row["resource_id"] != focus["resource_id"]
                    or row["origin"]["entity"]["entity_hash"] != focus["origin"]["entity"]["entity_hash"]
                    or any(row.get(k) != candidate[k] for k in ("case_id", "event_time", "source", "rule_id"))
                    or not start <= triage._time(row["event_time"]) <= end
                    or triage._time(row["created_at"]) > triage._time(focus["created_at"])):
                excluded["candidate_changed"] += 1
                continue
            row["audit"] = store.list_audit(row["case_id"])
            state = check_case(row, bucket)
            if state != "verified":
                excluded[state] += 1
                continue
            chosen.append(row)
        except (CaseNotFound, BotoCoreError, ClientError, KeyError, TypeError, ValueError, AttributeError, OverflowError):
            excluded["candidate_unavailable"] += 1
    report["included"] = len(chosen)
    return chosen, report


def separate_later(brief):
    """Time comparisons refer to event time only, not what an analyst knew at the time."""
    if brief["state"] != "verified":
        return
    rows = brief["timeline"]
    end = triage._time(rows[brief["anchor"]]["event_time"])
    prior, later = [], []
    for link in brief["links"]:
        at = triage._time(rows[link["to"]]["event_time"])
        (prior if at <= end else later).append(link)
    brief.update(links=prior, later_links=later, ordering="event_time")
