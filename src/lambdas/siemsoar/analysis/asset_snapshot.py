"""Advisory, prior observations only. No authority over scope or response."""
import hashlib
import json
import re
from contextlib import closing
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError

from siemsoar import aws
from siemsoar.analysis.triage import _time
from siemsoar.util import now

PREFIX = "context/v1/"
MAX_BYTES = 4096
FIELDS = {"packages", "services", "processes", "cis_passed", "cis_failed", "cis_not_applicable", "vulnerability_documents"}


def object_key(subject):
    if not re.fullmatch("[0-9a-f]{64}", subject):
        raise ValueError("invalid asset identity")
    return PREFIX + subject + ".json"


def validate(row, subject):
    if row["schema"] != "asset-v1" or row["subject"] != subject:
        raise ValueError("snapshot identity mismatch")
    counts = row["counts"]
    if not isinstance(counts, dict) or set(counts) != FIELDS:
        raise ValueError("invalid count fields")
    if any(type(v) is not int or not 0 <= v < 10**12 for k, v in counts.items()
           if k != "vulnerability_documents" or v is not None):
        raise ValueError("invalid counts")
    if not re.fullmatch("[0-9a-f]{64}", row["cis_policy_sha256"]):
        raise ValueError("invalid policy digest")
    interval = row["interval_seconds"]
    if type(interval) is not int or interval <= 0:
        raise ValueError("missing Syscollector interval")
    scan = _time(row["inventory_at"])
    capture = _time(row["collected_at"])
    if not (scan <= capture and _time(row["cis_at"]) <= capture):
        raise ValueError("inconsistent timestamps")
    return scan + timedelta(seconds=interval)


def read(client, bucket, subject, event_time, at, *, version_id=None):
    params = {"VersionId": version_id} if version_id else {}
    response = client.get_object(Bucket=bucket, Key=object_key(subject), **params)
    with closing(response["Body"]) as stream:
        raw = stream.read(MAX_BYTES + 1)
    version = response.get("VersionId")
    if not version or version == "null":
        return {"state": "unversioned"}
    if len(raw) > MAX_BYTES:
        return {"state": "oversized"}
    row = json.loads(raw)
    expires = validate(row, subject)
    captured = _time(row["collected_at"])
    event = _time(event_time)
    ref = {"version_id": version, "sha256": hashlib.sha256(raw).hexdigest(), "collected_at": captured.isoformat(),
           "expires_at": expires.isoformat(), "interval_seconds": row["interval_seconds"]}
    if event > at:
        return {**ref, "state": "future_event"}
    if captured > event or response["LastModified"] > event:
        return {**ref, "state": "after_event"}
    ref["age_at_event_seconds"] = int((event - captured).total_seconds())
    if at >= expires:
        return {**ref, "state": "expired"}
    return {**ref, "state": "prior_observation", "counts": row["counts"], "inventory_at": _time(row["inventory_at"]).isoformat(),
            "cis_at": _time(row["cis_at"]).isoformat(), "cis_policy_sha256": row["cis_policy_sha256"]}


def capture(case, quality, bucket, blocked):
    if blocked or quality != "eligible":
        return {"state": "excluded", "reason": blocked or quality}
    entity = case["origin"]["entity"]
    if entity["kind"] != "ec2_instance":
        return {"state": "not_applicable"}
    if (case["origin"].get("evidence") or {}).get("version_id") in (None, "", "null"):
        return {"state": "excluded", "reason": "unversioned_alert"}
    subject = entity["entity_hash"]
    checked = now()
    try:
        observation = read(aws.fast_client("s3"), bucket, subject, case["event_time"], checked)
    except (BotoCoreError, ClientError, OSError) as exc:
        observation = {"state": "unavailable", "error": type(exc).__name__}
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        observation = {"state": "invalid"}
    return {"subject": subject, "event_time": case["event_time"], "checked_at": checked.isoformat(), **observation}


def replay(client, bucket, record):
    """Independent operator verification of the saved version. Never changes response eligibility."""
    trace = record.get("decision_trace") or {}
    saved = trace.get("asset_snapshot") or {}
    if saved.get("state") != "prior_observation":
        return "not_applicable"
    try:
        subject = record["origin"]["entity"]["entity_hash"]
        if saved["subject"] != subject or record["event_time"] != saved["event_time"] or not saved["version_id"]:
            return "mismatch"
        observed = read(client, bucket, subject, record["event_time"], _time(saved["checked_at"]),
                        version_id=saved["version_id"])
        return "match" if saved == {**observed, "subject": subject, "event_time": record["event_time"],
                                     "checked_at": saved["checked_at"]} else "mismatch"
    except (BotoCoreError, ClientError, OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return "unavailable"
