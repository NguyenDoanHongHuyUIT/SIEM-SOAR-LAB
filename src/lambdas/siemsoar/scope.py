"""Side-effect-free scope checks shared by enrichment and offline shadow review."""
from .schema import PLAN_EC2, PLAN_IAM, PLAN_NONE


def evaluate(plan, facts, *, sample=False):
    """Only explicit facts may satisfy a check. Never perform a resource lookup here."""
    checks = []
    proposed = plan.get("type")

    def result(code, effective, known=True):
        return {"version": 1, "candidate": proposed, "checks": checks, "reason": code,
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
        checks.append({"field": field, "required": required, "actual": actual if observed else None, "passed": ok})
        if not ok:
            return result(field, PLAN_NONE, observed)
    return result("in_scope", proposed)


CHECKS = {
    PLAN_EC2: (("instance_exists", True), ("protected", False), ("workload", True)),
    PLAN_IAM: (("allowed_prefix", True), ("user_exists", True), ("key_active", True)),
}
