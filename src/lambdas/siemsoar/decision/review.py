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


def supports_containment(assessment, digest):
    """An analyst declaration bound to one dossier. The external record is not authenticated here."""
    if not isinstance(assessment, dict) or set(assessment) != {
            "investigation_sha256", "activity", "necessity", "evidence_ref"}:
        return False
    ref = assessment["evidence_ref"]
    return bool(isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
                and assessment["investigation_sha256"] == digest
                and assessment["activity"] == "unauthorized" and assessment["necessity"] == "required"
                and isinstance(ref, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", ref)
                and ref != digest)


def valid(case, reference, reason):
    ref = ((case.get("origin") or {}).get("evidence") or {})
    return bool(eligible(case) and isinstance(reference, dict) and isinstance(reason, str) and reason.strip()
                and reference.get("verified_opening") == ref["sha256"]
                and supports_containment(reference.get("assessment"), reference.get("sha256"))
                and reference.get("review_key") == playbooks.review_key(case))
