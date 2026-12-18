"""Shared alert fields, validation and canonical keys."""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import UTC, datetime
from typing import Any

from siemsoar.decision.policy import entity_paths, policy
from siemsoar.util import iso

INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
RUN_ID_RE = re.compile(r"(?<![A-Za-z0-9_-])run_id=([A-Za-z0-9_-]{4,64})(?![A-Za-z0-9_-])")
INTEGRAL_RE = re.compile(r"-?[0-9]+(?:[.]0+)?")
MAX_RAW_BYTES = 200_000

PLAN_EC2 = "ec2_isolate"
PLAN_IAM = "iam_key_disable"
PLAN_NONE = "none"


class UnsupportedEvent(ValueError):
    """Raised when an EventBridge event is not a supported alert source."""


class InvalidEvent(ValueError):
    """Raised when a supported source sends fields that cannot support reliable processing or measurement."""


# --------------------------------------------------------------------------- generic field access
def dig(obj: Any, path: str) -> Any:
    """Value at a dotted path ("a.b.0.c": digits index lists); None when any step is missing or not traversable."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
        if cur is None:
            return None
    return cur


def _scalar(value: Any) -> str | int | float | bool | None:
    """Only scalars are context; containers and empty strings are not (they would bloat DynamoDB and the cards)."""
    if isinstance(value, bool) or (isinstance(value, (int, float)) and math.isfinite(value)):
        return value
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def extract_entities(family: str, detail: dict) -> dict[str, Any]:
    """Context named by policy `entities.<family>`: first path that holds a scalar wins; integers are coerced."""
    integers = set(policy()["entities"]["integers"]["names"])
    out: dict[str, Any] = {}
    for name, paths in entity_paths(family).items():
        for path in paths:
            value = _scalar(dig(detail, path))
            if value is None:
                continue
            if name in integers and isinstance(value, str):
                # Wazuh stores JSON numbers as doubles and prints some as "80.000000": accept integral decimals only
                if not INTEGRAL_RE.fullmatch(value):
                    continue  # a non-numeric "port" is noise, try the next path
                value = int(value.split(".", 1)[0])
            out[name] = value
            break
    return out


# --------------------------------------------------------------------------- time, severity, hashing
def _event_time(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidEvent(f"missing {field}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as err:
        raise InvalidEvent(f"invalid {field}: expected ISO-8601 timestamp") from err
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidEvent(f"invalid {field}: timezone offset is required")
    return iso(parsed.astimezone(UTC))


def ocsf_caption(severity_id: int) -> str:
    """Caption of an OCSF severity_id (policy `ocsf.severity_id`)."""
    return dict(policy()["ocsf"]["severity_id"]).get(severity_id, "Unknown")


def severity_summary(case: dict) -> str:
    """What the approver reads: vendor-native severity and OCSF caption. Cases created before the OCSF fields hold a
    number on the retired 0-100 scale (with `severity_label`): shown as such, never converted."""
    if "severity_id" not in case:
        return f"{case.get('severity_label', 'unknown')} (legacy score {case.get('severity', '?')}/100)"
    native = case.get("severity_native")
    label = native if native is not None else case.get("severity", "Unknown")
    return f"{label} (OCSF: {ocsf_caption(case['severity_id'])})"


def _hash(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode(), usedforsecurity=False).hexdigest()[:20]


def _dedup_key(source: str, family_prefix: str, values: dict[str, Any]) -> str:
    fields = policy()["dedup"][source]
    return _hash(family_prefix, *(str(values.get(f, "")) for f in fields))


def _trim_raw(obj: dict) -> dict:
    """Keep the stored raw alert below the EventBridge/DynamoDB-friendly size bound."""
    blob = json.dumps(obj, default=str)
    if len(blob) <= MAX_RAW_BYTES:
        return obj
    slim = dict(obj)
    slim.pop("full_log", None)
    return {**{k: slim[k] for k in list(slim)[:12]}, "_truncated": True}


def _plan(plan_type: str = PLAN_NONE, params: dict | None = None, **notes: Any) -> dict:
    return {"type": plan_type, "params": params or {}, **notes}
