"""Enrichment. Also downgrades the plan to notify-only when the target does not exist (e.g. GuardDuty
samples) or lies outside the containment scope (protected, not zone=workload, IAM user without the lab prefix)."""

from __future__ import annotations

from botocore.exceptions import ClientError
from siemsoar import aws
from siemsoar.analysis import asset_snapshot, scope, triage
from siemsoar.config import settings
from siemsoar.decision import playbooks, review
from siemsoar.decision.policy import policy, policy_digest
from siemsoar.detection.schema import PLAN_EC2, PLAN_IAM, PLAN_NONE
from siemsoar.response import actions as response
from siemsoar.util import iso

from handlers._common import dry_run_of, load

NOTIFY_ONLY = {"type": PLAN_NONE, "params": {}}


def _criticality(tags: dict) -> str:
    """The asset's `criticality` tag, only when it is an OCSF caption (compared exactly); otherwise Unknown."""
    value = tags.get("criticality")
    return value if value in policy()["ocsf"]["asset_criticality"] else "Unknown"


def _observation(source, path, value, **context):
    return {"source": source, "path": path, "observed_at": iso(), "value": value, **context}


def _protection(tags, source, cfg):
    key = cfg.protected_tag
    return _observation(source, "Tags", tags.get(key), key=key, present=key in tags,
                        operator="absent_or_false", setting="PROTECTED_TAG")


def _ec2_facts(plan):
    cfg = settings()
    source = "ec2:DescribeInstances"
    try:
        info = response.describe_instance(plan["params"]["instance_id"])
    except response.NotFound:
        return {}, {"instance_exists": _observation(source, "error", "NotFound")}
    tags = info["tags"]
    enrichment = {"name": info["name"], "state": info["state"], "vpc_id": info["vpc_id"],
                  "criticality": _criticality(tags), "owner": tags.get("owner"),
                  "zone": tags.get(cfg.zone_tag), "internet_exposed": bool(info["public_ip"]),
                  "security_groups": info["security_groups"]}
    zone = policy()["scope"]["workload_zone"]
    observations = {
        "instance_exists": _observation(source, "Reservations[].Instances[].State.Name", info["state"]),
        "protected": _protection(tags, source, cfg),
        "workload": _observation(source, "Tags", tags.get(cfg.zone_tag), key=cfg.zone_tag, present=cfg.zone_tag in tags,
                                 setting="ZONE_TAG", operator="equals", expected=zone)}
    return enrichment, observations


def _iam_facts(plan):
    user = plan["params"]["user_name"]
    cfg = settings()
    prefix = cfg.iam_target_prefix
    observations = {"allowed_prefix": _observation("opening_alert", "resource.accessKeyDetails.userName",
                                                   None, operator="starts_with", setting="IAM_TARGET_PREFIX",
                                                   expected=prefix, value_ref="response_plan.params.user_name")}
    allowed = user.startswith(prefix) if prefix else None
    if not allowed:
        return {}, observations
    source = "iam:ListAccessKeys"
    try:
        keys = response.list_keys(user)
        status = keys.get(plan["params"]["access_key_id"])
        observations["key_active"] = _observation(source, "AccessKeyMetadata[].Status", status,
                                                  present=status is not None, operator="equals", expected="Active")
        source = "iam:ListUserTags"
        tags = {t["Key"]: t["Value"] for t in aws.client("iam").list_user_tags(UserName=user)["Tags"]}
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchEntity":
            observations["user_exists"] = _observation(source, "error", "NoSuchEntity")
            return {}, observations
        raise
    observations["user_exists"] = _observation(source, "Tags", None, returned=True)
    observations["protected"] = _protection(tags, source, cfg)
    return {"criticality": _criticality(tags), "owner": tags.get("owner"), "key_status": status}, observations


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
    advisory = playbooks.assist_only() or "analysis_candidate" in case
    if advisory:
        plan = case.get("analysis_candidate", plan)
    origin = case.get("origin") or {}
    ref = origin.get("evidence") or {}
    block = None
    if (event.get("op") == "enrich" or "workflow_sha256" in event) and event.get("workflow_sha256") != playbooks.revision():
        block = "workflow_revision_mismatch"
    elif origin.get("policy_sha256") != policy_digest():
        block = "policy_unverified"
    elif origin.get("initial_target_sha256") != scope.target_hash(plan):
        block = "initial_target_mismatch"
    elif not ref.get("sha256") or not ref.get("key") or ref["key"] != case.get("raw_ref") or ref.get("truncated"):
        block = "raw_evidence_incomplete"
    resolution_note = ""
    if not block and not case.get("sample") and plan.get("requested") == PLAN_EC2 and plan.get("unresolved"):
        instance_id, how = resolve_agent(plan)
        if instance_id:
            plan = {"type": PLAN_EC2, "params": {"instance_id": instance_id}, "resolved_via": how}
            old = case.get("resource", {})
            store.update_case(case["case_id"], resource={**old, "type": "ec2_instance", "id": instance_id,
                                                         "agent_name": old.get("id")}, resource_id=instance_id)
            store.audit(case["case_id"], "agent_resolved", "system", {"instance_id": instance_id, "via": how})
        else:
            resolution_note = how
    selected = playbooks.binding(plan)
    if not block and plan["type"] != PLAN_NONE and not selected:
        block = "invalid_playbook_target"
    enrichment, observations = {}, {}
    if not block and not case.get("sample") and plan["type"] in FACTS:
        enrichment, observations = FACTS[plan["type"]](plan)
    context_snapshot = triage.analyze(store.table, {**case, "dry_run": dry_run_of(event)})
    decision = scope.evaluate(plan, {}, sample=case.get("sample", False), observations=observations)
    decision["triage"] = context_snapshot
    decision["asset_snapshot"] = asset_snapshot.capture(
        case, context_snapshot["input_quality"], settings().evidence_bucket, block)
    decision["policy_sha256"] = policy_digest()
    decision["opening_sha256"] = ref.get("sha256")
    decision["target_sha256"] = scope.target_hash(plan)
    if review.required({**case, "dry_run": False}):
        if block or dry_run_of(event) or decision["effective"] == PLAN_NONE:
            decision["rule_review"] = {"state": "not_evaluated", "reason": block or (
                "dry_run" if dry_run_of(event) else decision["reason"])}
        else:
            checks = review.eligibility_checks({**case, "response_plan": plan})
            decision["rule_review"] = {"state": "eligible" if all(checks.values()) else "blocked", "checks": checks}
            if not all(checks.values()):
                block = "rule_review_unavailable"
        decision["rule_review"]["logic_sha256"] = review.LOGIC
    if block and not case.get("sample") and (plan["type"] != PLAN_NONE or plan.get("requested")):
        decision.update(effective=PLAN_NONE, complete=False, reason=block)
    if advisory:
        decision["response_mode"] = "assist_only"
        if decision["effective"] != PLAN_NONE:
            decision.update(effective=PLAN_NONE, reason="assist_only")
    if decision["effective"] != PLAN_NONE:
        decision["playbook"] = selected
    decision["resolved_via"] = plan.get("resolved_via")
    facts = scope.derive(plan, observations)
    exists = facts.get("instance_exists", facts.get("user_exists"))
    notes = {"assist_only": "Investigation only. No containment proposed or authorized.",
             "rule_review_unavailable": "Unverified rule, lifecycle or versioned evidence. Review only.",
             "provider_sample": "Review only (sample finding)", "instance_exists": "target instance not found",
             "protected": f"target carries {settings().protected_tag}=true: notify only",
             "workload": f"instance is not in zone={policy()['scope']['workload_zone']} (tag {settings().zone_tag}): notify only",
             "allowed_prefix": f"IAM user {plan.get('params', {}).get('user_name')} is outside the containment scope",
             "user_exists": "target IAM user not found", "key_active": "key missing or inactive: notify only",
             "unsupported_plan": "unsupported plan: notify only", "unresolved_target": resolution_note}
    note = notes.get(decision["reason"], "")
    if not decision["complete"] and decision["reason"] in observations:
        note = f"Unverified scope condition: {decision['reason']}"
    if decision["effective"] != plan["type"] or case.get("sample"):
        plan = NOTIFY_ONLY
    updates = {"enrichment": enrichment, "response_plan": plan, "resource_exists": exists,
               "dry_run": dry_run_of(event), "decision_trace": decision}
    if note:
        updates["plan_note"] = note
    store.update_case(case["case_id"], **updates)
    store.audit(case["case_id"], "enriched", "system", {"plan": plan["type"], "note": note, "trace": decision})
    return {"plan_type": plan["type"], "plan_params": plan["params"], "resource_exists": exists,
            "playbook": decision.get("playbook")}
