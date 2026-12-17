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
    selection = alert.get("selection")
    extra = alert.get("extra") or {}
    if source == "guardduty":
        basis = alert.get("plan_basis")
        severity_source = alert.get("severity_source")
    else:
        groups = extra.get("groups", [])
        prefix = policy()["wazuh"]["response"]["group_prefix"]
        selection = {"response_groups": sorted({g for g in groups if g.startswith(prefix)}),
                     "lifecycle": sorted(set(groups) & {"siemsoar_" + s for s in ("active", "enforce", "shadow", "deprecated")}),
                     "signature_id": extra.get("signature_id"), "rejected": plan.get("rejected")}
        revisions = {g.removeprefix("siemsoar_rev_") for g in groups if re.fullmatch(r"siemsoar_rev_[a-f0-9]{7,40}", g)}
        if len(revisions) == 1:
            revision = revisions.pop()
        basis = ("Rule requested EC2 isolation. Target eligibility is checked during enrichment."
                 if requested == "ec2_isolate" else "Rule supplied no supported containment request.")
        if plan.get("rejected"):
            basis = plan["rejected"]
        severity_source = policy()[source]["source"]
    return {"source": source, "title": alert.get("title"), "last_seen": (alert.get("extra") or {}).get("last_seen"),
            "rule_id": alert["rule_id"], "rule_revision": revision, "policy_sha256": policy_digest(),
            "selection": selection, "run_id_conflict": bool(alert.get("run_id_conflict")),
            "delivery_id": alert.get("delivery_id") or alert["source_id"],
            "severity_source": severity_source, "severity_native": alert.get("severity_native"),
            "severity_id": alert.get("severity_id"), "requested_plan": requested, "basis": basis, "evidence": evidence}


OBSERVATIONS = {
    "guardduty": {"service_name": "Service", "api_call": "API", "remote_ip": "Remote IP",
                  "finding_count": "Occurrences", "last_seen": "Last observed"},
    "wazuh": {"user": "Account", "file_event": "File event", "file_path": "Path", "src_ip": "Source IP",
              "agent_ip": "Agent IP"},
    "suricata": {"signature_id": "Signature", "signature_confidence": "ET confidence",
                 "src_ip": "Source IP", "src_port": "Source port", "dest_ip": "Destination IP",
                 "dest_port": "Destination port", "proto": "Protocol"},
}


def observations(case: dict) -> dict:
    """Only display selected scalar fields from the event that opened this case."""
    extra = case.get("extra") or {}
    fields = OBSERVATIONS.get(case.get("source"), {})
    return {label: extra[key] for key, label in fields.items()
            if isinstance(extra.get(key), (str, int, float)) and str(extra[key]).strip()}


def response_impact(case: dict, gate: str) -> str:
    plan = (case.get("response_plan") or {}).get("type")
    if case.get("dry_run"):
        return "Simulation only. Approval will not change the resource."
    if plan == "ec2_isolate":
        if gate == "restore":
            restart = " Restart the instance stopped during containment." if case.get("instance_stopped") else ""
            return "Restore the original network access and lift session restrictions." + restart
        return ("Snapshot volumes, isolate network access and revoke role sessions where applicable. "
                "Stopping the instance also discards in-memory data.")
    if plan == "iam_key_disable":
        if gate == "restore":
            return ("Confirmed compromise rotates the key. False positive restores the previous key status. "
                    "Both lift session restrictions.")
        return "Disable the selected access key and revoke user sessions. Applications using them may lose access."
    return "Review only. No containment action is proposed."


def decision_context(case: dict, gate: str = "approval") -> str:
    """Plain text shared by Slack and email. Never include raw log data, task tokens or plan parameters."""
    origin = case.get("origin") or {}
    evidence = origin.get("evidence")
    mode = {True: "DRY RUN", False: "LIVE"}.get(case.get("dry_run"), "Mode unknown")
    if case.get("sample"):
        mode += " | SAMPLE FINDING"
    lines = [f"{mode} | Opening event: {case.get('event_time') or 'unknown'}",
             origin.get("basis") or "Original policy rationale unavailable."]
    lines.append(response_impact(case, gate))
    observed = observations(case)
    if observed:
        lines.append("Opening alert observations")
        for label, value in observed.items():
            text = " ".join(str(value).split())
            lines.append(f"{label}: {text if len(text) <= 110 else text[:109] + '…'}")
    if case.get("alert_count", 1) > 1:
        lines.append("Additional alerts were merged. Check the case history before deciding.")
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
    record["decision_trace"] = case.get("decision_trace")
    record["effective_plan"] = plan.get("type")
    record["resolved_via"] = plan.get("resolved_via")
    record["asset"] = {k: v for k, v in (case.get("enrichment") or {}).items()
                       if k in {"criticality", "zone", "state", "internet_exposed", "key_status"}}
    record["history"] = history
    record["opening_observations"] = observations(case)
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
