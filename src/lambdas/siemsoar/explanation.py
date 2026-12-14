"""Decision context captured at ingestion and read back without reapplying today's policy."""

import hashlib
import re
from functools import cache

from botocore.exceptions import BotoCoreError, ClientError

from . import aws
from .policy import POLICY_PATH, policy


@cache
def policy_digest() -> str:
    return hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest()


def origin_of(alert: dict, evidence: dict | None) -> dict:
    source = alert["source"]
    plan = alert["response_plan"]
    requested = plan.get("requested", plan["type"])
    revision = None
    if source == "guardduty":
        basis = alert.get("plan_basis")
        severity_source = alert.get("severity_source")
    else:
        groups = (alert.get("extra") or {}).get("groups", [])
        revisions = {g.removeprefix("siemsoar_rev_") for g in groups if re.fullmatch(r"siemsoar_rev_[a-f0-9]{7,40}", g)}
        if len(revisions) == 1:
            revision = revisions.pop()
        basis = ("Rule requested EC2 isolation. Target eligibility is checked during enrichment."
                 if requested == "ec2_isolate" else "Rule supplied no supported containment request.")
        severity_source = policy()[source]["source"]
    return {"rule_id": alert["rule_id"], "rule_revision": revision, "policy_sha256": policy_digest(),
            "delivery_id": alert.get("delivery_id") or alert["source_id"],
            "severity_source": severity_source, "severity_native": alert.get("severity_native"),
            "severity_id": alert.get("severity_id"), "requested_plan": requested, "basis": basis, "evidence": evidence}


def decision_context(case: dict) -> str:
    """Plain text shared by Slack and email. Never include raw log data, task tokens or plan parameters."""
    origin = case.get("origin") or {}
    evidence = origin.get("evidence")
    mode = {True: "DRY RUN", False: "LIVE"}.get(case.get("dry_run"), "Mode unknown")
    if case.get("sample"):
        mode += " | SAMPLE FINDING"
    lines = [f"{mode} | Opening event: {case.get('event_time') or 'unknown'}",
             origin.get("basis") or "Original policy rationale unavailable."]
    if case.get("plan_note"):
        lines.append(f"Scope check: {case['plan_note']}")
    via = (case.get("response_plan") or {}).get("resolved_via")
    if via:
        lines.append(f"Target resolved by: {via}")
    if case.get("source") in {"wazuh", "suricata"}:
        lines.append(f"Rule revision: {origin.get('rule_revision') or 'unknown'}")
    if evidence:
        kind = "partial" if evidence.get("truncated") else "stored"
        lines.append(f"First alert: {kind} | SHA-256 prefix: {evidence['sha256'][:12]}")
    elif case.get("raw_ref"):
        lines.append("First alert referenced, digest unavailable.")
    else:
        lines.append("First alert evidence unavailable.")
    if origin.get("policy_sha256"):
        lines.append(f"Policy SHA-256 prefix: {origin['policy_sha256'][:12]}")
    if case.get("containment_verification"):
        lines.append(f"Containment verification: {case['containment_verification']}")
    return "\n".join(" ".join(line.split())[:300] for line in lines)


def decision_record(case: dict, audit: list[dict]) -> dict:
    """Only expose allowlisted audit details. Missing history stays unknown on older cases."""
    history = []
    for row in audit:
        detail = row.get("detail") or {}
        entry = {key: row.get(key) for key in ("ts", "actor", "action")}
        for key in ("decision", "channel", "reason", "reasons", "verdict", "source_id", "event_time", "origin", "alert_count",
                    "checks", "aws_principal", "from",
                    "verification", "stopped", "dry_run", "via", "plan", "note"):
            if key in detail:
                entry[key] = detail[key]
        if str(entry["action"]).startswith("decision:"):
            entry.setdefault("reason", None)
        history.append(entry)
    fields = ("case_id", "status", "source", "source_id", "rule_id", "event_time", "mitre", "alert_count",
              "severity", "severity_id", "severity_native", "severity_label", "origin", "raw_ref", "resource_id",
              "recommendation", "approve_statement", "plan_note", "dry_run", "sample", "approval_decision",
              "pre_action_state_ref", "containment_verification", "restore_verification", "failure_error",
              "safe_state", "manual_recovery_at", "verdict", "fp_reason", "approver", "evidence_snapshots")
    record = {key: case.get(key) for key in fields}
    plan = case.get("response_plan") or {}
    record["effective_plan"] = plan.get("type")
    record["resolved_via"] = plan.get("resolved_via")
    record["asset"] = {k: v for k, v in (case.get("enrichment") or {}).items()
                       if k in {"criticality", "zone", "state", "internet_exposed", "key_status"}}
    record["history"] = history
    recorded_alerts = 1 + sum(item["action"] == "alert_deduplicated" for item in history)
    record["alert_count_matches_history"] = recorded_alerts == case.get("alert_count", 1)
    return record


def verify_evidence(record: dict, bucket: str) -> bool:
    """Check recorded bytes in the operator-selected bucket. A missing digest cannot establish integrity."""
    client = aws.client("s3")

    def check(ref: dict | None) -> str:
        if not ref or not ref.get("key") or not ref.get("sha256"):
            return "unavailable"
        args = {"Bucket": bucket, "Key": ref["key"]}
        if ref.get("version_id"):
            args["VersionId"] = ref["version_id"]
        try:
            with client.get_object(**args)["Body"] as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
        except (BotoCoreError, ClientError, OSError) as exc:
            return f"read_error: {type(exc).__name__}"
        return "match" if digest == ref["sha256"] else "mismatch"

    checks = {"opening_alert": check((record.get("origin") or {}).get("evidence"))}
    if record.get("pre_action_state_ref") or record.get("containment_verification"):
        checks["pre_action_state"] = check(record.get("pre_action_state_ref"))
    for i, row in enumerate(record["history"]):
        if row["action"] == "alert_deduplicated":
            checks[f"history[{i}]"] = check((row.get("origin") or {}).get("evidence"))
    record["evidence_checks"] = checks
    return record["alert_count_matches_history"] and all(result == "match" for result in checks.values())
