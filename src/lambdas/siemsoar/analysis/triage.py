"""Read-only context at notification time. Never change the target or grant response authority."""
import hashlib
import json
import re
import tomllib
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from boto3.dynamodb.types import TypeDeserializer
from botocore.exceptions import BotoCoreError, ClientError

from siemsoar import aws
from siemsoar.decision.policy import POLICY_PATH
from siemsoar.detection.entities import VERSION, fingerprint
from siemsoar.util import from_ddb, iso

CONFIG = POLICY_PATH.with_name("triage.toml").read_bytes()
RULE = tomllib.loads(CONFIG.decode())
DIGEST = hashlib.sha256(CONFIG).hexdigest()
LOGIC = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
if (RULE.get("version") != 2 or RULE.get("basis") != "operator-policy" or not RULE.get("reason")
        or type(RULE.get("lookback_minutes")) is not int or not 1 <= RULE["lookback_minutes"] <= 1440
        or type(RULE.get("history_days")) is not int or not 1 <= RULE["history_days"] <= 90
        or type(RULE.get("max_rows")) is not int or not 1 <= RULE["max_rows"] <= 50):
    raise ValueError("invalid triage policy")
ERRORS = (ClientError, BotoCoreError, OSError, ValueError, TypeError, KeyError, AttributeError,
          OverflowError, NotImplementedError)


def _time(value):
    stamp = datetime.fromisoformat(value)
    if stamp.utcoffset() is None:
        raise ValueError("missing time zone")
    return stamp.astimezone(UTC)


def _subject(case):
    origin = case["origin"]
    entity = origin["entity"]
    source = case["source"]
    target = case["resource_id"]
    if (entity.get("version") != VERSION or origin.get("source") != source
            or source not in ("guardduty", "wazuh", "suricata")):
        return None
    scope = case["resource"] if source == "guardduty" else origin["envelope_scope"]
    account, region = scope["account"], scope["region"]
    if region != aws.region() or not re.fullmatch("[0-9]{12}", account):
        return None
    kind = entity["kind"]
    if kind == "ec2_instance" and re.fullmatch("i-(?:[a-f0-9]{8}|[a-f0-9]{17})", target):
        lookup = ("ResourceName", target)
        expected = fingerprint(kind, account, region, target)
    elif kind == "iam_access_key" and source == "guardduty" and re.fullmatch("AKIA[A-Z0-9]{16}", target.split("/")[-1]):
        lookup = ("AccessKeyId", target.split("/")[-1])
        expected = fingerprint(kind, account, lookup[1])
    else:
        return None
    return (account, lookup) if entity.get("entity_hash") == expected else None


def quality(case):
    """First blocking condition. Keep unknown metadata distinct from a negative observation."""
    if case.get("sample") is True:
        return "sample"
    if case.get("dry_run") is True:
        return "dry_run"
    origin = case.get("origin") or {}
    if not isinstance(origin, dict):
        return "missing_entity"
    entity = origin.get("entity") or {}
    if not isinstance(entity, dict) or not entity:
        return "missing_entity"
    if origin.get("run_id_conflict"):
        return "conflicting_run"
    if case.get("run_id") or entity.get("run_hash"):
        return "trial"
    if entity.get("state") != "resolved":
        return "unresolved_entity"
    if case.get("sample") is not False or entity.get("sample") is not False or case.get("dry_run") is not False:
        return "unknown_mode"
    if not case.get("rule_id") or case.get("rule_id") != origin.get("rule_id"):
        return "rule_mismatch"
    try:
        if not _subject(case):
            return "subject_mismatch"
    except ERRORS:
        return "incomplete_subject"
    try:
        if _time(case["event_time"]) > _time(case["created_at"]):
            return "time_conflict"
    except ERRORS:
        return "invalid_time"
    return "eligible"


def _history(table, case, start, end, *, previous=False):
    upper = iso(end) if previous else case["created_at"]
    page = aws.fast_client("dynamodb").query(
        TableName=table.name, IndexName="resource-index", ScanIndexForward=False, Limit=RULE["max_rows"],
        KeyConditionExpression="resource_id = :id AND created_at BETWEEN :start AND :end",
        ExpressionAttributeValues={":id": {"S": case["resource_id"]}, ":start": {"S": iso(start)},
                                   ":end": {"S": upper}},
        ProjectionExpression="case_id, created_at, resource_id, #res, #src, rule_id, event_time, #o, #s, dry_run, run_id",
        ExpressionAttributeNames={"#res": "resource", "#src": "source", "#o": "origin", "#s": "sample"})
    rows = []
    decoder = TypeDeserializer()
    peer = case["origin"]["entity"].get("peer_hash")
    dropped = Counter()
    for item in page["Items"]:
        row = from_ddb({k: decoder.deserialize(v) for k, v in item.items()})
        if row.get("case_id") == case["case_id"]:
            continue
        try:
            stamp = _time(row["event_time"])
            reason = quality(row)
            if reason != "eligible":
                dropped[reason] += 1
                continue
            entity = row["origin"]["entity"]
            if not start <= stamp <= end or (previous and stamp == end):
                dropped["outside_window"] += 1
                continue
            if entity["entity_hash"] != case["origin"]["entity"]["entity_hash"]:
                dropped["different_entity"] += 1
                continue
            rows.append({"case_id": row["case_id"], "source": row["source"], "rule_id": row["rule_id"],
                         "event_time": row["event_time"], "same_peer": bool(peer and peer == entity.get("peer_hash")),
                         "same_rule": (case["source"], case["rule_id"]) == (row["source"], row["rule_id"])})
        except ERRORS:
            dropped["invalid_record"] += 1
    rows.sort(key=lambda r: _time(r["event_time"]))
    return {"state": "partial" if page.get("LastEvaluatedKey") else "read", "excluded": sum(dropped.values()),
            "exclusions": dict(dropped), "rows": rows}


def _baseline(table, case, end):
    start = end - timedelta(days=RULE["history_days"])
    history = _history(table, case, start, end, previous=True)
    # Only observed case openings. Zero telemetry coverage cannot establish normal activity.
    return {**history, "start": start.isoformat(), "end_exclusive": end.isoformat(),
            **_statistics(history["rows"], start)}


def _statistics(rows, start):
    return {"source_counts": dict(Counter(r["source"] for r in rows)),
            "same_rule": sum(r["same_rule"] for r in rows),
            "days_observed": len({(_time(r["event_time"]) - start).days for r in rows}),
            "anomaly": "unassessed"}


def _trail(account, lookup, start, end):
    page = aws.fast_client("cloudtrail").lookup_events(
        LookupAttributes=[{"AttributeKey": lookup[0], "AttributeValue": lookup[1]}],
        StartTime=start, EndTime=end, MaxResults=RULE["max_rows"])
    rows = []
    for event in page["Events"]:
        raw = json.loads(event["CloudTrailEvent"])
        actor = raw.get("userIdentity") or {}
        if (raw.get("recipientAccountId") != account or raw.get("awsRegion") != aws.region()
                or not start <= event["EventTime"] <= end or raw.get("eventID") != event["EventId"]):
            continue
        if lookup[0] == "ResourceName":
            if not any(r.get("ResourceName") == lookup[1] and r.get("ResourceType") == "AWS::EC2::Instance"
                       for r in event.get("Resources", [])):
                continue
        elif actor.get("accessKeyId") != lookup[1]:
            continue
        principal = actor.get("principalId")
        rows.append({"event_id": event["EventId"], "event_time": event["EventTime"].isoformat(),
                     "event_name": event["EventName"], "actor_type": actor.get("type"),
                     "actor_hash": fingerprint("principal", actor.get("accountId"), principal) if principal else None,
                     "error_code": raw.get("errorCode")})
    rows.sort(key=lambda r: _time(r["event_time"]))
    return {"state": "partial" if page.get("NextToken") else "read", "rows": rows}


def _read(fn, *args):
    try:
        return fn(*args)
    except ERRORS as exc:
        return {"state": "unavailable", "error": type(exc).__name__, "rows": []}


def recommendation(history, cloudtrail, source):
    other = [r for r in history["rows"] if r["source"] != source]
    if any(r["same_peer"] for r in other):
        return "investigate_shared_peer"
    if other:
        return "investigate_related_sources"
    if history["rows"] or cloudtrail["rows"]:
        return "review_activity"
    if any(part["state"] != "read" for part in (history, cloudtrail)):
        return "verify_sources"
    return "review_only"


def analyze(table, case):
    result = {"policy_sha256": DIGEST, "logic_sha256": LOGIC, "version": RULE["version"],
              "lookback_minutes": RULE["lookback_minutes"],
              "max_rows": RULE["max_rows"], "necessity": "unassessed", "recommendation": "review_only",
              "history": {"state": "not_queried", "rows": []}, "cloudtrail": {"state": "not_queried", "rows": []}}
    reason = quality(case)
    result["input_quality"] = reason
    result["baseline"] = {"state": "not_queried", "rows": [], "anomaly": "unassessed"}
    if reason != "eligible":
        return result
    try:
        subject = _subject(case)
        end = _time(case["event_time"])
        start = end - timedelta(minutes=RULE["lookback_minutes"])
    except ERRORS:
        result["input_quality"] = "invalid_window"
        return result
    result["window"] = {"start": start.isoformat(), "end": end.isoformat()}
    result["history"] = _read(_history, table, case, start, end)
    result["baseline"].update(_read(_baseline, table, case, start))
    if start < datetime.now(UTC) - timedelta(days=90):
        result["cloudtrail"]["state"] = "outside_retention"
    else:
        result["cloudtrail"] = _read(_trail, *subject, start, end)
    result["recommendation"] = recommendation(result["history"], result["cloudtrail"], case["source"])
    return result


def replay(snapshot, source):
    """Check the decision against recorded inputs only. No network or present-day data."""
    if not snapshot:
        return "not_recorded"
    try:
        if snapshot["policy_sha256"] != DIGEST or snapshot["logic_sha256"] != LOGIC:
            return "different_revision"
        history, trail = snapshot["history"], snapshot["cloudtrail"]
        baseline = snapshot["baseline"]
        if baseline["state"] in ("read", "partial"):
            start = _time(baseline["start"])
            end = _time(baseline["end_exclusive"])
            if (end != _time(snapshot["window"]["start"]) or end - start != timedelta(days=RULE["history_days"])
                    or any(not start <= _time(row["event_time"]) < end for row in baseline["rows"])
                    or any(baseline[k] != v for k, v in _statistics(baseline["rows"], start).items())):
                return "mismatch"
        elif baseline["state"] not in ("not_queried", "unavailable") or baseline["rows"]:
            return "mismatch"
        skipped = all(p["state"] == "not_queried" and p["rows"] == [] for p in (history, trail))
        if skipped != (snapshot["input_quality"] != "eligible"):
            return "mismatch"
        expected = "review_only" if skipped else recommendation(history, trail, source)
        if (snapshot["version"] == RULE["version"] and snapshot["lookback_minutes"] == RULE["lookback_minutes"]
                and snapshot["max_rows"] == RULE["max_rows"] and snapshot["necessity"] == "unassessed"
                and snapshot["recommendation"] == expected):
            return "match"
    except ERRORS:
        pass
    return "mismatch"
