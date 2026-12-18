"""Human evidence gate for host and network rules. A request group alone cannot authorize action."""
import re

from siemsoar.decision import playbooks
from siemsoar.decision.policy import policy


def required(case):
    origin = case.get("origin") or {}
    return case.get("dry_run") is not True and any(
        source in ("wazuh", "suricata") for source in (case.get("source"), origin.get("source")))


def eligible(case):
    origin = case.get("origin") or {}
    ref = origin.get("evidence") or {}
    selection = origin.get("selection") or {}
    source, rid = case.get("source"), case.get("rule_id")
    plan = (case.get("response_plan") or {}).get("type")
    response = policy()["wazuh"]["response"]
    return bool(source == origin.get("source") and rid == origin.get("rule_id")
                and f"{source}:{rid}:{plan}" in response["reviewable"]
                and selection.get("lifecycle") in (["siemsoar_active"], ["siemsoar_enforce"])
                and selection.get("response_groups") == [response["group_prefix"] + str(plan)]
                and origin.get("rule_revision") and not origin.get("run_id_conflict")
                and ref.get("version_id") not in (None, "", "null") and not ref.get("truncated")
                and re.fullmatch("[a-f0-9]{64}", str(ref.get("sha256"))))


def valid(case, reference, reason):
    ref = ((case.get("origin") or {}).get("evidence") or {})
    return bool(eligible(case) and isinstance(reference, dict) and isinstance(reason, str) and reason.strip()
                and reference.get("verified_opening") == ref["sha256"]
                and re.fullmatch("[a-f0-9]{64}", str(reference.get("sha256")))
                and reference.get("review_key") == playbooks.review_key(case))
