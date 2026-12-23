"""Pre-flight checks before any containment: scope, protection tag, permission dry run, circuit breaker."""

from __future__ import annotations

from botocore.exceptions import ClientError
from siemsoar import aws
from siemsoar.analysis import scope
from siemsoar.config import settings
from siemsoar.decision import playbooks, review
from siemsoar.decision.policy import policy, policy_digest
from siemsoar.detection.schema import PLAN_EC2, PLAN_IAM
from siemsoar.errors import BreakerOpen, PreflightFailed
from siemsoar.response import actions as response

from handlers._common import config_of, dry_run_of, load, state_of


def _tags_iam(user: str) -> dict:
    return {t["Key"]: t["Value"] for t in aws.client("iam").list_user_tags(UserName=user)["Tags"]}


def handler(event, context=None):
    store, case = load(event)
    if playbooks.assist_only() or (case.get("decision_trace") or {}).get("response_mode") == "assist_only":
        raise PreflightFailed("investigation only, containment disabled")
    if case.get("sample"):
        raise PreflightFailed("sample findings cannot trigger containment")
    cfg, plan = settings(), case["response_plan"]
    if not scope.consistent(case, policy_digest()):
        raise PreflightFailed("missing or inconsistent scope evidence, target or policy revision")
    frozen = state_of(event).get("steps", {}).get("enrich", {}).get("out", {})
    if frozen.get("plan_type") != plan["type"] or frozen.get("plan_params") != plan["params"]:
        raise PreflightFailed("workflow target differs from the reviewed proposal")
    binding = playbooks.binding(plan)
    if (not binding or event.get("workflow_sha256") != playbooks.revision() or frozen.get("playbook") != binding
            or case["decision_trace"].get("playbook") != binding):
        raise PreflightFailed("workflow or playbook changed since enrichment")
    reference = case.get("approval_investigation")
    if review.required(case) and not review.valid(case, reference, case.get("approval_rationale"), case.get("approval_decision")):
        raise PreflightFailed("missing or stale rule review")
    if reference and reference.get("review_key") != playbooks.review_key(case):
        raise PreflightFailed("case changed since investigation review")
    decision = state_of(event).get("approval", {}).get("decision")
    if decision not in playbooks.approvals(plan["type"]) or case.get("approval_decision") != decision:
        raise PreflightFailed("approval differs from the recorded playbook decision")
    dry_run = dry_run_of(event)
    if case.get("dry_run") is not dry_run:
        raise PreflightFailed("execution mode differs from enrichment")
    checks: dict = {}

    if plan["type"] == PLAN_EC2:
        iid = plan["params"]["instance_id"]
        try:
            info = response.describe_instance(iid)
        except response.NotFound as err:
            raise PreflightFailed(f"instance {iid} not found") from err
        if info["state"] in {"terminated", "shutting-down"}:
            raise PreflightFailed(f"instance {iid} is {info['state']}")
        if scope.protection(info["tags"], cfg.protected_tag) is not False:
            raise PreflightFailed(f"instance {iid} protection check failed for {cfg.protected_tag}")
        zone = policy()["scope"]["workload_zone"]
        if info["tags"].get(cfg.zone_tag) != zone:
            raise PreflightFailed(f"instance {iid} is not in zone={zone} (tag {cfg.zone_tag})")
        holder = info["tags"].get(response.CASE_TAG)
        if holder and holder != case["case_id"]:
            # a second alert on a host that is already contained: its "pre-action state" would be the isolation SG
            raise PreflightFailed(f"instance {iid} is already isolated by case {holder}; decide on that case")
        if not response.check_modify_permission(iid):
            raise PreflightFailed("EC2 DryRun: SOAR role lacks ModifyInstanceAttribute on target")
        checks = {"target": iid, "zone": info["tags"][cfg.zone_tag], "ec2_dry_run": "ok"}
    elif plan["type"] == PLAN_IAM:
        user, key = plan["params"]["user_name"], plan["params"]["access_key_id"]
        if not cfg.iam_target_prefix or not user.startswith(cfg.iam_target_prefix):
            raise PreflightFailed(f"IAM user {user} outside allowed prefix {cfg.iam_target_prefix!r}")
        try:
            tags = _tags_iam(user)
            keys = response.list_keys(user)
        except ClientError as err:
            raise PreflightFailed(f"cannot read IAM user {user}: {err.response['Error']['Code']}") from err
        if scope.protection(tags, cfg.protected_tag) is not False:
            raise PreflightFailed(f"IAM user {user} protection check failed for {cfg.protected_tag}")
        if keys.get(key) != "Active":
            raise PreflightFailed("access key missing or no longer active")
        checks = {"target": f"{user}/{key}", "key_status": keys[key]}
    else:
        raise PreflightFailed("case has no containment plan")

    limit, window = config_of(event).get("breaker_limit", cfg.breaker_limit), config_of(event).get(
        "breaker_window", cfg.breaker_window)
    count, tripped = store.breaker_register(case["case_id"], limit, window)
    breaker = {"count": count, "limit": limit, "window_seconds": window, "count_source": "CaseStore.breaker_register",
               "settings": {k: "execution" if k in config_of(event) else "runtime"
                            for k in ("breaker_limit", "breaker_window")}}
    if tripped:
        store.audit(case["case_id"], "circuit_breaker_open", "system", breaker)
        raise BreakerOpen(f"{count} isolations in {window}s exceeds limit {limit}")
    store.audit(case["case_id"], "preflight_ok", "system",
                {**checks, "playbook": binding, "breaker": count, "breaker_check": breaker, "dry_run": dry_run})
    return {"plan_type": plan["type"], "checks": checks, "breaker_count": count}
