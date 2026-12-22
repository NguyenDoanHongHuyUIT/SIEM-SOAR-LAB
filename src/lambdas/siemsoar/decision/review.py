"""Human evidence gate for host and network rules. A request group alone cannot authorize action."""
import hashlib
import re
from pathlib import Path

from siemsoar.decision import playbooks
from siemsoar.decision.policy import policy

LOGIC = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def required(case):
    origin = case.get("origin") or {}
    return case.get("dry_run") is not True and any(
        source in ("wazuh", "suricata") for source in (case.get("source"), origin.get("source")))


def eligibility_checks(case):
    """Metadata checks only. Content verification and human assessment are separate gates."""
    origin = case.get("origin") or {}
    ref = origin.get("evidence") or {}
    selection = origin.get("selection") or {}
    source, rid = case.get("source"), case.get("rule_id")
    plan = (case.get("response_plan") or {}).get("type")
    response = policy()["wazuh"]["response"]
    version = ref.get("version_id")
    revision = origin.get("rule_revision")
    digest = ref.get("sha256")
    return {
        "source_matches_origin": bool(source and source == origin.get("source")),
        "rule_matches_origin": bool(rid and rid == origin.get("rule_id")),
        "wazuh.response.reviewable": f"{source}:{rid}:{plan}" in response["reviewable"],
        "selection.lifecycle": selection.get("lifecycle") in (["siemsoar_active"], ["siemsoar_enforce"]),
        "selection.response_groups": selection.get("response_groups") == [response["group_prefix"] + str(plan)],
        "rule_revision_format": isinstance(revision, str) and bool(re.fullmatch("[a-f0-9]{7,40}", revision)),
        "no_run_id_conflict": origin.get("run_id_conflict") is False,
        "evidence.version_id": isinstance(version, str) and version.strip() not in ("", "null"),
        "evidence.not_truncated": ref.get("truncated") is False,
        "evidence.sha256_format": isinstance(digest, str) and bool(re.fullmatch("[a-f0-9]{64}", digest)),
    }


def eligible(case):
    return all(eligibility_checks(case).values())


def assessment_state(assessment, digest, decision, evidence_sha256):
    """Classify a human assessment. A file digest establishes identity, never truth or authorship."""
    fields = {"investigation_sha256", "activity", "necessity", "evidence_ref", "evidence_sha256", "decision"}
    if decision == "approve_and_stop":
        fields.update(("stop_necessity", "stop_reason"))
    if not isinstance(assessment, dict) or set(assessment) != fields:
        return "invalid_fields"
    if assessment["decision"] != decision or decision not in ("approve", "approve_and_stop", "acknowledge"):
        return "decision_mismatch"
    for expected, name in ((digest, "investigation_sha256"), (evidence_sha256, "evidence_sha256")):
        if (not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected)
                or assessment[name] != expected):
            return name + "_mismatch"
    ref = assessment["evidence_ref"]
    if (not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", ref)
            or ref in (digest, evidence_sha256) or digest == evidence_sha256):
        return "invalid_independent_reference"
    activity, necessity = assessment["activity"], assessment["necessity"]
    if activity not in ("authorized", "unauthorized", "unknown") or necessity not in ("required", "not_required", "unassessed"):
        return "invalid_assessment"
    if activity == "unknown" or necessity == "unassessed":
        return "manual_review"
    if activity == "authorized" and necessity == "required":
        return "conflicting_assessment"
    if necessity == "not_required":
        return "no_containment" if decision == "acknowledge" else "decision_mismatch"
    if decision == "acknowledge":
        return "decision_mismatch"
    if decision == "approve_and_stop":
        reason = assessment["stop_reason"]
        if (assessment["stop_necessity"] != "required" or not isinstance(reason, str)
                or not reason.strip() or len(reason) > 200 or not reason.isprintable()):
            return "stop_not_justified"
    return "supports_containment"


def valid(case, reference, reason, decision):
    ref = ((case.get("origin") or {}).get("evidence") or {})
    if not isinstance(reference, dict) or reference.get("review_key") != playbooks.review_key(case):
        return False
    state = assessment_state(reference.get("assessment"), reference.get("sha256"), decision,
                             reference.get("checked_evidence_sha256"))
    common = (isinstance(reason, str) and reason.strip() and ref.get("sha256")
              and reference.get("verified_opening") == ref["sha256"]
              and reference.get("checked_evidence_sha256") != ref["sha256"])
    if decision == "acknowledge":
        return bool(common and state == "no_containment")
    return bool(common and eligible(case) and state == "supports_containment"
                and (decision != "approve_and_stop"
                     or reference["assessment"]["stop_reason"].strip().casefold() != reason.strip().casefold()))


def recorded(case, history):
    """Compare the persisted assessment with the human decision audit, without inferring intent."""
    ref = case.get("approval_investigation") or {}
    if not isinstance(ref, dict) or not ref.get("assessment"):
        return "not_recorded"
    if not ref.get("checked_evidence_sha256"):
        return "legacy_unverified"
    rows = [r for r in history if str(r.get("action")).startswith("decision:approval:")]
    if len(rows) != 1 or rows[0].get("investigation") != ref or rows[0].get("channel") != "cli":
        return "audit_mismatch"
    decision = rows[0]["action"].split(":")[-1]
    if decision != (case.get("approval_decision") or "acknowledge"):
        return "decision_mismatch"
    rationale = rows[0].get("reason")
    if decision != "acknowledge" and rationale != case.get("approval_rationale"):
        return "rationale_mismatch"
    if not valid(case, ref, rationale, decision):
        return "invalid_or_changed"
    return "match"
