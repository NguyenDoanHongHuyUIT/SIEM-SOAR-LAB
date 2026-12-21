"""Operator-attested change windows. A match never determines authorization."""
import re

from boto3.dynamodb.conditions import Key
from siemsoar.detection.entities import fingerprint
from siemsoar.detection.fields import dig
from siemsoar.util import iso

from evaluation.evidence.correlation import evidence_reader
from evaluation.intel.activity_context import _time

# Only compare explicit identities, never infer a creator from a destination user or a message.
ACTORS = {"data.audit.auid", "data.win.eventdata.subjectUserSid"}
SUBJECTS = {"data.dstuser", "data.win.eventdata.targetUserName", "data.audit.acct"}
FIELDS = {"change_id", "instance_id", "rule_id", "start", "end", "actor_field", "actor", "subject_field", "subject"}


def _identity(value):
    return (isinstance(value, str) and 0 < len(value) <= 128 and value.isprintable()
            and value == value.strip() and value.lower() not in {"unknown", "unset", "-", "-1", "4294967295", "s-1-0-0"})


def _valid(item):
    recorded, start, end = (_time(item.get(k)) for k in ("recorded_at", "start", "end"))
    return (all(isinstance(item.get(k), str) for k in FIELDS)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", item["change_id"])
            and re.fullmatch(r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", item["instance_id"])
            and re.fullmatch(r"[0-9]{1,12}", item["rule_id"])
            and item["actor_field"] in ACTORS and item["subject_field"] in SUBJECTS
            and _identity(item["actor"]) and _identity(item["subject"])
            and recorded and start and end and recorded < start < end)


def register(table, fields, principal):
    item = {**fields, "recorded_at": iso(), "recorded_by": principal}
    if set(fields) != FIELDS or not _valid(item) or not principal:
        raise ValueError("invalid change scope, identity or future window")
    item.update(pk="CHANGE#" + fields["instance_id"], sk=fields["change_id"])
    table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
    return {k: item[k] for k in ("instance_id", "change_id", "recorded_at", "recorded_by")}


def _records(table, target):
    request = {"KeyConditionExpression": Key("pk").eq("CHANGE#" + target), "ConsistentRead": True}
    while True:
        page = table.query(**request)
        for row in page["Items"]:
            if (not _valid(row) or row.get("instance_id") != target or row.get("sk") != row["change_id"]
                    or not row.get("recorded_by")):
                raise ValueError("invalid change registry entry")
            yield row
        if not page.get("LastEvaluatedKey"):
            break
        request["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _match(row, payload):
    checks = {}
    for key in ("actor", "subject"):
        path = row[key + "_field"]
        value = dig(payload, path)
        checks[key] = {"field": path, "matches": value == row[key] if _identity(value) else None}
    values = [c["matches"] for c in checks.values()]
    state = "mismatch" if False in values else "partial" if None in values else "match"
    return {**{k: row[k] for k in ("change_id", "recorded_at", "recorded_by", "start", "end", "rule_id")},
            "state": state, "checks": checks}


def change_context(table, case, client, bucket):
    result = {"authorization": "unknown", "deliveries": []}
    target = case.get("resource_id")
    if case.get("source") != "wazuh" or case.get("sample") is not False or not target:
        return result
    records = list(_records(table, target))
    events = [case] + [a.get("detail") or {} for a in case.get("audit", []) if a.get("action") == "alert_deduplicated"]
    for index, event in enumerate(events):
        row = {"index": index, "state": "unavailable", "candidates": []}
        result["deliveries"].append(row)
        origin = event.get("origin") or {}
        entity = origin.get("entity") or {}
        scope = origin.get("envelope_scope") or {}
        stamp = _time(event.get("event_time"))
        if (not stamp or origin.get("source") != "wazuh" or origin.get("run_id_conflict")
                or entity.get("state") != "resolved" or entity.get("sample") is not False
                or entity.get("entity_hash") != fingerprint("ec2_instance", scope.get("account"), scope.get("region"), target)
                or scope.get("account") != table.table_arn.split(":")[4]
                or scope.get("region") != table.meta.client.meta.region_name):
            continue
        candidates = [r for r in records if origin.get("rule_id") == r["rule_id"]
                      and _time(r["start"]) <= stamp < _time(r["end"])]
        if not candidates:
            row["state"] = "no_overlap"
            continue
        if not bucket:
            continue
        verified = []
        error = evidence_reader(client, bucket, on_verified=verified.append)(origin, event["event_time"])
        if error:
            row["reason"] = error
        else:
            row["candidates"] = [_match(r, verified[0]) for r in candidates]
            row["state"] = "ambiguous" if len(candidates) > 1 else row["candidates"][0]["state"]
    result["review"] = _review(result["deliveries"])
    return result


def _review(deliveries):
    matched = sorted({candidate["change_id"] for row in deliveries for candidate in row["candidates"]
                      if candidate["state"] == "match"})
    if not matched:
        return {"recommendation": "unassessed", "matched_change_ids": []}
    # A mixed case cannot inherit the disposition of a single matching delivery.
    complete = all(row["state"] == "match" for row in deliveries)
    return {"recommendation": "review_only" if complete else "resolve_conflict", "matched_change_ids": matched}


def resolve_changes(context, resolved, evidence_ref):
    """An explicit analyst response to conflicting evidence, never an automated approval."""
    expected = context.get("review", {}).get("matched_change_ids", [])
    if sorted(resolved) != expected:
        raise ValueError("review the matching records and specify --resolve-change once per matching change ID")
    if expected:
        if evidence_ref.casefold() in {item.casefold() for item in expected}:
            raise ValueError("use evidence independent of the matching change")
        return {"resolved_change_ids": expected, "recommendation": context["review"]["recommendation"]}
    return {}
