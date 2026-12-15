"""Compare audit rows against an independently pinned, read-only snapshot of their hashes."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from boto3.dynamodb.types import TypeSerializer


def _canonical(value: dict):
    """Preserve DynamoDB types and numeric precision. Only sets and map keys are unordered."""
    kind, data = next(iter(value.items()))
    if kind == "M":
        data = {key: _canonical(child) for key, child in data.items()}
    elif kind == "L":
        data = [_canonical(child) for child in data]
    elif kind in {"SS", "NS", "BS"}:
        data = sorted(data)
    return {kind: data}


def _encode(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=bytes.hex).encode()


def snapshot(table) -> dict:
    # Scan audit keys directly so deleting the case metadata cannot hide its history.
    started = datetime.now(UTC).isoformat()
    serializer = TypeSerializer()
    rows = {}
    pages = table.meta.client.get_paginator("scan").paginate(
        TableName=table.name, ConsistentRead=True,
        FilterExpression="begins_with(pk, :case) AND begins_with(sk, :audit)",
        ExpressionAttributeValues={":case": "CASE#", ":audit": "AUDIT#"})
    for page in pages:
        for item in page["Items"]:
            case = rows.setdefault(item["pk"], {})
            if item["sk"] in case:
                raise ValueError("duplicate audit key during scan, retry when the table is stable")
            case[item["sk"]] = hashlib.sha256(_encode(_canonical(serializer.serialize(item)))).hexdigest()
    return {"format": 1, "table": table.table_arn, "table_id": table.table_id, "started": started,
            "finished": datetime.now(UTC).isoformat(), "rows": rows}


def create(table, path: Path) -> dict:
    data = snapshot(table)
    rows = data["rows"]
    if not rows:
        raise ValueError("no audit records found")
    payload = _encode(data)
    with path.open("xb") as target:
        target.write(payload)
    return {"sha256": hashlib.sha256(payload).hexdigest(), "cases": len(rows),
            "entries": sum(map(len, rows.values())), "started": data["started"], "finished": data["finished"]}


def verify(table, path: Path, sha256: str) -> dict:
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != sha256.lower():
        raise ValueError("checkpoint digest mismatch")
    saved = json.loads(payload)
    if saved["format"] != 1 or saved["table"] != table.table_arn or saved["table_id"] != table.table_id:
        raise ValueError("checkpoint format or table identity mismatch")
    before = saved["rows"]
    current = snapshot(table)
    after = current["rows"]
    changes = {"modified": [], "missing": [], "added": []}
    matched = 0
    for pk in sorted(before.keys() | after.keys()):
        old, new = before.get(pk, {}), after.get(pk, {})
        for sk in sorted(old.keys() | new.keys()):
            if sk not in old:
                change = "added"
            elif sk not in new:
                change = "missing"
            elif old[sk] != new[sk]:
                change = "modified"
            else:
                matched += 1
                continue
            changes[change].append({"pk": pk, "sk": sk})
    return {"identical": not any(changes.values()), "matched": matched, **changes,
            "checkpoint_at": saved["finished"], "checked_at": current["finished"]}
