"""Side-effect-free scope checks shared by enrichment and offline shadow review."""
import hashlib
import json

from siemsoar.config import settings
from siemsoar.decision.policy import policy
from siemsoar.detection.schema import PLAN_EC2, PLAN_IAM, PLAN_NONE
from siemsoar.util import from_ddb, to_ddb


def target_hash(plan):
    """Bind the reviewed proposal to the exact parameters without publishing credentials."""
    fields = {k: plan[k] for k in ("type", "params", "requested", "unresolved", "resolve_via") if k in plan}
    return hashlib.sha256(json.dumps(from_ddb(to_ddb(fields)), sort_keys=True).encode()).hexdigest()


def protection(tags, key):
    # An absent optional tag is distinct from an explicit false value.
    if key not in tags:
        return False
    return {"true": True, "false": False}.get(str(tags[key]).strip().lower())


def derive(plan, observations):
    """Reconstruct the predicates from the recorded API fields, never from the verdict."""
    facts = {}
    for field, obs in observations.items():
        value = obs.get("value")
        source = obs.get("source")
        if field == "instance_exists" and source == "ec2:DescribeInstances":
            if obs.get("path") == "error" and value == "NotFound":
                facts[field] = False
            elif obs.get("path") == "Reservations[].Instances[].State.Name" and value:
                facts[field] = True
        elif field == "user_exists" and source in {"iam:ListAccessKeys", "iam:ListUserTags"}:
            if obs.get("path") == "error" and value == "NoSuchEntity":
                facts[field] = False
            elif obs.get("returned") is True:
                facts[field] = True
        elif field == "protected":
            expected_source = "ec2:DescribeInstances" if plan["type"] == PLAN_EC2 else "iam:ListUserTags"
            if source == expected_source and obs.get("key"):
                if obs.get("present") is False and value is None:
                    facts[field] = False
                elif obs.get("present") is True:
                    facts[field] = protection({obs["key"]: value}, obs["key"])
        elif field == "workload" and source == "ec2:DescribeInstances":
            if obs.get("present") is True and obs.get("expected") == policy()["scope"]["workload_zone"] and value:
                facts[field] = value == obs["expected"]
        elif field == "allowed_prefix" and source == "opening_alert":
            user = plan.get("params", {}).get("user_name")
            if user and obs.get("expected"):
                facts[field] = user.startswith(obs["expected"])
        elif field == "key_active" and source == "iam:ListAccessKeys" and obs.get("expected") == "Active":
            if obs.get("present") is False and value is None:
                facts[field] = False
            elif obs.get("present") is True and value in {"Active", "Inactive"}:
                facts[field] = value == obs["expected"]
    return facts


def consistent(case, digest):
    """Recheck a stored proposal against the reviewed target and scope policy before acting."""
    trace = case.get("decision_trace") or {}
    origin = case.get("origin") or {}
    plan = case.get("response_plan") or {}
    action = plan.get("type")
    if (action not in CHECKS or trace.get("version") != 2 or trace.get("input") != "collector"
            or trace.get("complete") is not True or trace.get("effective") != action or trace.get("candidate") != action
            or trace.get("reason") != "in_scope" or origin.get("requested_plan") != action
            or origin.get("policy_sha256") != digest or trace.get("policy_sha256") != digest
            or trace.get("target_sha256") != target_hash(plan) or case.get("sample")):
        return False
    evidence = origin.get("evidence") or {}
    if (not evidence.get("key") or evidence.get("key") != case.get("raw_ref") or evidence.get("truncated")
            or not evidence.get("sha256") or trace.get("opening_sha256") != evidence["sha256"]
            or trace.get("scope_policy") != policy()["scope"] or trace.get("resolved_via") != plan.get("resolved_via")
            or (not plan.get("resolved_via") and origin.get("initial_target_sha256") != target_hash(plan))):
        return False
    checks = trace.get("checks") or []
    if len(checks) != len(CHECKS[action]):
        return False
    cfg = settings()
    bindings = {
        "protected": {"path": "Tags", "setting": "PROTECTED_TAG", "key": cfg.protected_tag,
                      "operator": "absent_or_false"},
        "workload": {"path": "Tags", "setting": "ZONE_TAG", "key": cfg.zone_tag, "operator": "equals"},
        "allowed_prefix": {"path": "resource.accessKeyDetails.userName", "setting": "IAM_TARGET_PREFIX",
                           "expected": cfg.iam_target_prefix, "operator": "starts_with",
                           "value_ref": "response_plan.params.user_name"},
        "user_exists": {"source": "iam:ListUserTags", "path": "Tags"},
        "key_active": {"path": "AccessKeyMetadata[].Status", "operator": "equals"},
    }
    for item, (field, required) in zip(checks, CHECKS[action], strict=True):
        obs = item.get("observation") or {}
        if any(obs.get(k) != v for k, v in bindings.get(field, {}).items()):
            return False
        if (item.get("field") != field or item.get("actual") is not required or item.get("required") is not required
                or item.get("passed") is not True or item.get("state") != "pass"
                or not obs.get("source") or not obs.get("path") or not obs.get("observed_at")):
            return False
    facts = derive(plan, {item["field"]: item["observation"] for item in checks})
    return all(facts.get(field) is required for field, required in CHECKS[action])


def evaluate(plan, facts, *, sample=False, observations=None):
    """Only explicit facts may satisfy a check. Never perform a resource lookup here."""
    if observations is not None:
        facts = derive(plan, observations)
    checks = []
    proposed = plan.get("type")

    def result(code, effective, known=True):
        return {"version": 2, "candidate": proposed, "checks": checks, "reason": code,
                "scope_policy": policy()["scope"], "necessity": "unassessed",
                "input": "supplied" if observations is None else "collector",
                "effective": effective, "complete": known}

    if sample:
        return result("provider_sample", PLAN_NONE)
    if plan.get("rejected"):
        return result(plan["rejected"], PLAN_NONE, False)
    if proposed == PLAN_NONE:
        if plan.get("unresolved") or plan.get("requested"):
            return result("unresolved_target", PLAN_NONE, False)
        return result("review_only", PLAN_NONE)
    if proposed not in CHECKS:
        return result("unsupported_plan", PLAN_NONE, False)
    for field, required in CHECKS[proposed]:
        actual = facts.get(field)
        observed = type(actual) is type(required)
        ok = actual == required if observed else None
        evidence = (observations or {}).get(field)
        if observations is not None and not evidence:
            ok = None
            observed = False
        checks.append({"field": field, "required": required, "actual": actual if observed else None, "passed": ok,
                       "observation": evidence, "state": "unknown" if ok is None else "pass" if ok else "fail"})
        if not ok:
            return result(field, PLAN_NONE, observed)
    return result("in_scope", proposed)


CHECKS = {
    PLAN_EC2: (("instance_exists", True), ("protected", False), ("workload", True)),
    PLAN_IAM: (("allowed_prefix", True), ("user_exists", True), ("key_active", True), ("protected", False)),
}
