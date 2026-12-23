"""Read the compiled playbook catalog. Only the ASL state machine executes actions."""
import hashlib
import json
import os
from functools import cache
from pathlib import Path


def assist_only():
    """Missing or unrecognized configuration never opts into containment."""
    return os.environ.get("RESPONSE_MODE") != "reviewed_execution"


@cache
def catalog():
    return json.loads(Path(__file__).with_suffix(".json").read_bytes())


def revision():
    return catalog()["workflow_sha256"]


def approvals(action):
    return tuple(catalog()["playbooks"].get(action, {}).get("approvals", ()))


def binding(plan):
    action = plan.get("type")
    spec = catalog()["playbooks"].get(action)
    params = plan.get("params")
    if not spec or not isinstance(params, dict) or set(params) != set(spec["parameters"]):
        return None
    if not all(isinstance(v, str) and v.strip() for v in params.values()):
        return None
    return {"action": action, "entry": spec["entry"], "workflow_sha256": revision()}


def review_key(case):
    """Bind an analyst snapshot to the opening evidence, alert count, scope observations and planned action."""
    fields = ("case_id", "source", "rule_id", "event_time", "alert_count", "sample", "dry_run", "response_plan",
              "decision_trace", "resource_id", "origin")
    body = json.dumps({k: case.get(k) for k in fields}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def preview(case):
    """Use historical bindings only. Path previews do not attest execution."""
    plan = case.get("response_plan") or {}
    recorded = (case.get("decision_trace") or {}).get("playbook")
    if plan.get("type") == "none":
        return {"state": "review_only"}
    if not recorded:
        return {"state": "unrecorded"}
    if recorded != binding(plan):
        return {"state": "unmatched_revision"}
    if type(case.get("dry_run")) is not bool:
        return {"state": "unknown_mode"}
    mode = "dry_run" if case["dry_run"] else "live"
    spec = catalog()["playbooks"][plan["type"]]
    return {"state": "matched", **recorded, "mode": mode, "possible_paths": spec["paths"][mode]}
