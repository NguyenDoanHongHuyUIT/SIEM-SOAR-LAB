"""Enrichment. Also downgrades the plan to notify-only when the target does not exist (e.g. GuardDuty
samples) or lies outside the containment scope (protected, not zone=workload, IAM user without the lab prefix)."""

from __future__ import annotations

from botocore.exceptions import ClientError
from siemsoar import aws, response, scope
from siemsoar.config import settings
from siemsoar.policy import policy
from siemsoar.schema import PLAN_EC2, PLAN_IAM, PLAN_NONE

from handlers._common import dry_run_of, load

NOTIFY_ONLY = {"type": PLAN_NONE, "params": {}}


def _criticality(tags: dict) -> str:
    """The asset's `criticality` tag, only when it is an OCSF caption (compared exactly); otherwise Unknown."""
    value = tags.get("criticality")
    return value if value in policy()["ocsf"]["asset_criticality"] else "Unknown"


def _ec2_facts(plan):
    cfg = settings()
    try:
        info = response.describe_instance(plan["params"]["instance_id"])
    except response.NotFound:
        return {}, {"instance_exists": False}
    tags = info["tags"]
    enrichment = {"name": info["name"], "state": info["state"], "vpc_id": info["vpc_id"],
                  "criticality": _criticality(tags), "owner": tags.get("owner"),
                  "zone": tags.get(cfg.zone_tag), "internet_exposed": bool(info["public_ip"]),
                  "security_groups": info["security_groups"]}
    return enrichment, {"instance_exists": True, "protected": tags.get(cfg.protected_tag, "").lower() == "true",
                        "workload": tags.get(cfg.zone_tag) == "workload"}


def _iam_facts(plan):
    user = plan["params"]["user_name"]
    if not user.startswith(settings().iam_target_prefix):
        return {}, {"allowed_prefix": False}
    try:
        keys = response.list_keys(user)
        tags = {t["Key"]: t["Value"] for t in aws.client("iam").list_user_tags(UserName=user)["Tags"]}
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchEntity":
            return {}, {"allowed_prefix": True, "user_exists": False}
        raise
    status = keys.get(plan["params"]["access_key_id"], "missing")
    return ({"criticality": _criticality(tags), "owner": tags.get("owner"), "key_status": status},
            {"allowed_prefix": True, "user_exists": True, "key_active": status == "Active"})


FACTS = {PLAN_EC2: _ec2_facts, PLAN_IAM: _iam_facts}


LOOKUP_STATES = ("pending", "running", "stopping", "stopped")


def resolve_agent(plan: dict) -> tuple[str | None, str]:
    """Map a Wazuh agent that is not named after an instance id to exactly one EC2 instance.

    Strategies and their order come from policy `resolution.wazuh_agent`. A strategy that matches several instances
    (overlapping private ranges, reused names) is an ambiguity, not a guess: the plan stays `none`.
    Returns (instance id or None, how it was resolved / why not).
    """
    info = plan.get("unresolved") or {}
    reasons = []
    for how in plan.get("resolve_via", []):
        if how == "private_ip" and info.get("agent_ip"):
            filters = [{"Name": "private-ip-address", "Values": [str(info["agent_ip"])]}]
        elif how == "name_tag" and info.get("agent_name"):
            filters = [{"Name": "tag:Name", "Values": [str(info["agent_name"])]}]
        else:
            continue
        hits = response.find_instances_where(filters, LOOKUP_STATES)
        if len(hits) == 1:
            return hits[0]["id"], how
        reasons.append(f"{how}: {len(hits)} instances matched")
        if len(hits) > 1:
            break
    return None, "agent could not be mapped to one EC2 instance (" + ("; ".join(reasons) or "no usable identifier") + ")"


def handler(event, context=None):
    store, case = load(event)
    plan = case.get("response_plan", {"type": PLAN_NONE, "params": {}})
    resolution_note = ""
    if not case.get("sample") and plan.get("requested") == PLAN_EC2 and plan.get("unresolved"):
        instance_id, how = resolve_agent(plan)
        if instance_id:
            plan = {"type": PLAN_EC2, "params": {"instance_id": instance_id}, "resolved_via": how}
            old = case.get("resource", {})
            store.update_case(case["case_id"], resource={**old, "type": "ec2_instance", "id": instance_id,
                                                         "agent_name": old.get("id")}, resource_id=instance_id)
            store.audit(case["case_id"], "agent_resolved", "system", {"instance_id": instance_id, "via": how})
        else:
            resolution_note = how
    enrichment, facts = {}, {}
    if not case.get("sample") and plan["type"] in FACTS:
        enrichment, facts = FACTS[plan["type"]](plan)
    decision = scope.evaluate(plan, facts, sample=case.get("sample", False))
    decision["resolved_via"] = plan.get("resolved_via")
    exists = facts.get("instance_exists", facts.get("user_exists"))
    notes = {"provider_sample": "Review only (sample finding)", "instance_exists": "target instance not found",
             "protected": f"instance carries {settings().protected_tag}=true: notify only",
             "workload": f"instance is not in zone=workload (tag {settings().zone_tag}): notify only",
             "allowed_prefix": f"IAM user {plan.get('params', {}).get('user_name')} is outside the containment scope",
             "user_exists": "target IAM user not found", "key_active": "key missing or inactive: notify only",
             "unsupported_plan": "unsupported plan: notify only", "unresolved_target": resolution_note}
    note = notes.get(decision["reason"], "")
    if decision["effective"] != plan["type"] or case.get("sample"):
        plan = NOTIFY_ONLY
    updates = {"enrichment": enrichment, "response_plan": plan, "resource_exists": exists,
               "dry_run": dry_run_of(event), "decision_trace": decision}
    if note:
        updates["plan_note"] = note
    store.update_case(case["case_id"], **updates)
    store.audit(case["case_id"], "enriched", "system", {"plan": plan["type"], "note": note, "trace": decision})
    return {"plan_type": plan["type"], "plan_params": plan["params"], "resource_exists": exists}
