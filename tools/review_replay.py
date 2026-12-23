"""Offline reconstruction of the host/network metadata gate. No AWS calls or response capabilities."""
import json
import os
import subprocess
from pathlib import Path

from siemsoar.decision import review
from siemsoar.decision.policy import policy, policy_digest


def replay(record):
    """Compare the original candidate, including cases downgraded to notify-only."""
    trace = record.get("decision_trace") or {}
    gate = trace.get("rule_review")
    if gate is None:
        if any((row.get("trace") or {}).get("rule_review") is not None
               for row in record.get("history", []) if row["action"] == "enriched"):
            return "audit_mismatch"
        return "unavailable"
    if not isinstance(gate, dict):
        return "invalid_gate"
    snapshots = [row.get("trace") for row in record["history"] if row["action"] == "enriched"]
    if snapshots != [trace]:
        return "audit_mismatch"
    if gate.get("logic_sha256") != review.LOGIC:
        return "logic_version_mismatch"
    if gate.get("state") == "not_evaluated":
        if "checks" in gate or not gate.get("reason") or trace.get("reason") == "rule_review_unavailable":
            return "invalid_gate"
        if record.get("dry_run") is not True and (trace.get("effective") != "none" or record.get("effective_plan") != "none"):
            return "outcome_mismatch"
        return "not_evaluated"
    origin = record.get("origin") or {}
    if not isinstance(origin, dict) or not isinstance(origin.get("selection"), dict):
        return "invalid_origin"
    if trace.get("policy_sha256") != policy_digest() or origin.get("policy_sha256") != policy_digest():
        return "policy_version_mismatch"
    if record.get("dry_run") is not False or not review.required(record) or record.get("sample"):
        return "unexpected_review"
    candidate = trace.get("candidate")
    if not candidate or candidate != origin.get("requested_plan") or candidate == "none":
        return "candidate_mismatch"
    ref = origin.get("evidence") or {}
    if not isinstance(ref, dict):
        return "evidence_reference_mismatch"
    if not ref.get("sha256") or ref["sha256"] != trace.get("opening_sha256") or not ref.get("key") or (
            ref["key"] != record.get("raw_ref") or ref.get("truncated")):
        return "evidence_reference_mismatch"
    expected = review.eligibility_checks({**record, "response_plan": {"type": candidate}})
    actual = gate.get("checks")
    if not isinstance(actual, dict) or actual.keys() != expected.keys() or any(actual[k] is not v for k, v in expected.items()):
        return "checks_mismatch"
    allowed = all(expected.values())
    outcome = ("eligible", candidate, "in_scope") if allowed else ("blocked", "none", "rule_review_unavailable")
    if allowed and trace.get("response_mode") == "assist_only":
        outcome = ("eligible", "none", "assist_only")
    if (gate.get("state"), trace.get("effective"), trace.get("reason")) != outcome or record.get("effective_plan") != outcome[1]:
        return "outcome_mismatch"
    return "match"


def opa_binding(record, executable: Path):
    """Evaluate only the TOML allowlist. Neither raw alerts nor credentials enter the OPA input."""
    if replay(record) != "match":
        return "not_evaluated"
    trace = record["decision_trace"]
    payload = {"subject": [record["source"], record["rule_id"], trace["candidate"]],
               "allowed": policy()["wazuh"]["response"]["reviewable"]}
    try:
        result = subprocess.run(  # noqa: S603 - operator-selected executable, fixed query, JSON on stdin
            [str(executable.resolve(strict=True)), "eval", "--stdin-input", "--format=raw",
             'concat(":", input.subject) in input.allowed'],
            input=json.dumps(payload), capture_output=True, text=True, timeout=10, check=True,
            env={k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}})
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unavailable"
    value = result.stdout.strip()
    if value not in {"true", "false"}:
        return "invalid_result"
    check = trace["rule_review"]["checks"]["wazuh.response.reviewable"]
    return "match" if (value == "true") is check else "mismatch"
