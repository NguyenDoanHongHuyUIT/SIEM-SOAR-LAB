"""Decision context captured at ingestion and read back without reapplying today's policy."""

import hashlib
import json
import re

from botocore.exceptions import BotoCoreError, ClientError

from siemsoar import aws
from siemsoar.analysis import asset_snapshot, scope, triage
from siemsoar.decision import playbooks, review
from siemsoar.decision.policy import policy, policy_digest
from siemsoar.detection import entities
from siemsoar.detection.schema import normalize_detail
from siemsoar.util import from_ddb, to_ddb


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
        selection = {"operator_policy": {"path": "wazuh.response", **policy()["wazuh"]["response"]},
                     "severity_path": ("detail." + policy()["suricata"]["signature_severity_path"]
                                       if source == "suricata" else "detail.rule.level"),
                     "response_path": "detail.rule.groups",
                     "response_groups": sorted({g for g in groups if g.startswith(prefix)}),
                     "lifecycle": sorted(set(groups) & {"siemsoar_" + s for s in ("active", "enforce", "shadow", "deprecated")}),
                     "signature_id": extra.get("signature_id"), "rejected": plan.get("rejected")}
        revisions = {g.removeprefix("siemsoar_rev_") for g in groups if re.fullmatch(r"siemsoar_rev_[a-f0-9]{7,40}", g)}
        if len(revisions) == 1:
            revision = revisions.pop()
        basis = plan.get("rejected") or ("rule_request" if requested != "none" else "no_action_requested")
        severity_source = policy()[source]["source"]
    envelope = alert.get("envelope_scope") or {}
    return {"entity": entities.resolve(alert, envelope), "envelope_scope": envelope,
            "source": source, "title": alert.get("title"), "last_seen": (alert.get("extra") or {}).get("last_seen"),
            "rule_id": alert["rule_id"], "rule_revision": revision, "policy_sha256": policy_digest(),
            "selection": selection, "initial_target_sha256": scope.target_hash(plan),
            "run_id_conflict": bool(alert.get("run_id_conflict")),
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
    trace = case.get("decision_trace") or {}
    if trace.get("response_mode") == "assist_only":
        lines.append("Investigation only | Containment disabled | Authorization unknown")
    if gate == "approval" and (snapshot := trace.get("triage")):
        lines.append(f"Triage: {snapshot['recommendation']} | Lookback: {snapshot['lookback_minutes']} min")
        if snapshot.get("input_quality"):
            lines.append(f"Input: {snapshot['input_quality']}")
        for name in ("history", "cloudtrail"):
            part = snapshot[name]
            count = str(len(part["rows"])) if part["state"] in ("read", "partial") else "unknown"
            lines.append(f"{name}: {part['state']} | observed rows: {count}")
        if (facts := snapshot.get("observations")) and snapshot["history"]["state"] in ("read", "partial"):
            lines.append(f"Other-source rows: {facts['other_source_rows']} | Shared peer: {facts['shared_peer_rows']}")
        baseline = snapshot.get("baseline") or {}
        if "days_observed" in baseline:
            lines.append(f"Earlier cases: {len(baseline['rows'])} | Same rule: {baseline['same_rule']} "
                         f"| Days with records: {baseline['days_observed']} | {baseline['state']}")
        elif baseline:
            lines.append(f"Earlier cases: {baseline['state']}")
    if gate == "approval" and (asset := trace.get("asset_snapshot")):
        if asset.get("state") == "prior_observation":
            counts = asset["counts"]
            lines.append(f"Prior inventory: {asset['inventory_at']} | Packages: {counts['packages']} "
                         f"| Services: {counts['services']} | CIS failed: {counts['cis_failed']} at {asset['cis_at']}")
        else:
            lines.append(f"Asset snapshot: {asset.get('state', 'unknown')}")
    if trace.get("version") == 2:
        lines.append("Lab policy | Resource eligibility only | Need for containment unassessed")
        selection = origin.get("selection") or {}
        if selection.get("severity_path"):
            lines.append(f"{selection['severity_path']}: {origin.get('severity_native', 'unknown')}")
        for item in trace["checks"]:
            obs = item.get("observation") or {}
            lines.append(f"{item['field']} = {item['state']} | {obs.get('source', 'unknown')} {obs.get('path', '')}")
    if review := trace.get("rule_review"):
        failed = sorted(field for field, passed in review.get("checks", {}).items() if passed is False)
        detail = ", ".join(failed) or review.get("reason")
        lines.append("Rule review eligibility | " + review["state"] + (f" | {detail}" if detail else ""))
    if trace.get("playbook"):
        book = trace["playbook"]
        lines.append(f"Playbook {book['action']} | Workflow SHA-256 prefix: {book['workflow_sha256'][:12]}")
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
                    "checks", "playbook", "investigation", "breaker_check", "trace", "aws_principal", "from",
                    "verification", "stopped", "dry_run", "via", "plan", "note"):
            if key in detail:
                entry[key] = detail[key]
        if str(entry["action"]).startswith("decision:"):
            entry.setdefault("reason", None)
        history.append(entry)
    fields = ("case_id", "status", "source", "source_id", "rule_id", "event_time", "mitre", "alert_count",
              "severity", "severity_id", "severity_native", "severity_label", "origin", "raw_ref", "resource_id",
              "recommendation", "approve_statement", "plan_note", "dry_run", "sample", "approval_decision",
              "approval_investigation", "approval_rationale", "pre_action_state_ref", "containment_verification",
              "restore_verification",
              "failure_error", "safe_state", "manual_recovery_at", "verdict", "fp_reason", "approver", "evidence_snapshots")
    record = {key: case.get(key) for key in fields}
    plan = case.get("response_plan") or {}
    record["assessment_replay"] = review.recorded(case, history)
    record["decision_trace"] = case.get("decision_trace")
    trace = record["decision_trace"] or {}
    record["triage_replay"] = triage.replay(trace.get("triage"), case.get("source"))
    if trace or (plan.get("type") in scope.CHECKS and case.get("status") not in {"NEW", "ENRICHING"}):
        record["scope_consistent"] = (scope.consistent(case, policy_digest()) if plan.get("type") in scope.CHECKS
                                      else trace.get("effective") == plan.get("type") and trace.get("version") == 2)
        recorded = [row.get("trace") for row in history if row["action"] == "enriched"]
        record["scope_audit_matches"] = bool(recorded and trace and recorded[-1] == trace)
    record["playbook_preview"] = playbooks.preview(case)
    record["effective_plan"] = plan.get("type")
    record["resolved_via"] = plan.get("resolved_via")
    record["asset"] = {k: v for k, v in (case.get("enrichment") or {}).items()
                       if k in {"criticality", "zone", "state", "internet_exposed", "key_status"}}
    record["history"] = history
    record["opening_observations"] = observations(case)
    recorded_alerts = 1 + sum(item["action"] == "alert_deduplicated" for item in history)
    record["alert_count_matches_history"] = recorded_alerts == case.get("alert_count", 1)
    return record


def replay_selection(record, body, *, merged=False):
    """Check the recorded selection against the original detail, only under the same policy."""
    origin = record.get("origin") or {}
    if origin.get("policy_sha256") != policy_digest():
        return "policy_unavailable"
    if not origin.get("initial_target_sha256"):
        return "legacy"
    if (origin.get("evidence") or {}).get("truncated"):
        return "truncated"
    try:
        detail = json.loads(body)
        alert = normalize_detail(origin["source"] if merged else record["source"], detail)
        alert["envelope_scope"] = origin.get("envelope_scope") or {}
        replay = from_ddb(to_ddb(origin_of(alert, None)))
    except (KeyError, AttributeError, TypeError, ValueError, OverflowError):
        return "invalid_source"
    keys = ("selection", "initial_target_sha256", "delivery_id", "requested_plan", "rule_revision", "basis",
            "source", "rule_id", "run_id_conflict", "severity_source", "severity_native", "severity_id")
    fields = ("source", "source_id", "rule_id", "event_time", "sample", "severity_native", "severity_id", "severity")
    if merged:
        fields = ("source_id", "event_time")
    if "entity" in origin:
        keys += ("entity",)
    mismatch = (any(origin.get(k) != replay.get(k) for k in keys)
                or any(record.get(k) != alert.get(k) for k in fields))
    return "mismatch" if mismatch else "match"


def verify_evidence(record: dict, bucket: str) -> bool:
    """Check recorded bytes in the operator-selected bucket. A missing digest cannot establish integrity."""
    client = aws.client("s3")
    record["asset_snapshot_replay"] = asset_snapshot.replay(client, bucket, record)

    record["selection_replay"] = "unavailable"

    record["merged_selection_replay"] = {}
    seen = set()

    def check(ref: dict | None, alert=None, label=None) -> str:
        if not ref or not ref.get("key") or not ref.get("sha256"):
            return "unavailable"
        if alert is not None:
            key = ref["key"]
            if not isinstance(key, str) or not key.startswith("raw/") or (alert is record and key != record.get("raw_ref")):
                return "reference_mismatch"
            version = ref.get("version_id")
            if not isinstance(version, str) or not version or version == "null":
                return "unversioned"
            origin = alert.get("origin") or {}
            identity = (origin.get("source"), origin.get("delivery_id"))
            if not all(isinstance(value, str) and value for value in identity):
                return "missing_identity"
            if identity in seen:
                return "duplicate_delivery"
            seen.add(identity)
        args = {"Bucket": bucket, "Key": ref["key"]}
        if ref.get("version_id"):
            args["VersionId"] = ref["version_id"]
        try:
            obj = client.get_object(**args)
            with obj["Body"] as stream:
                if "VersionId" in args and obj.get("VersionId") != args["VersionId"]:
                    return "version_mismatch"
                if alert is not None:
                    body = stream.read(1048577)
                    if len(body) > 1048576:
                        return "oversized"
                    digest = hashlib.sha256(body).hexdigest()
                    if digest == ref["sha256"]:
                        if alert is record:
                            record["selection_replay"] = replay_selection(record, body)
                        else:
                            record["merged_selection_replay"][label] = replay_selection(alert, body, merged=True)
                else:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
        except (BotoCoreError, ClientError, OSError) as exc:
            return f"read_error: {type(exc).__name__}"
        return "match" if digest == ref["sha256"] else "mismatch"

    checks = {"opening_alert": check((record.get("origin") or {}).get("evidence"), alert=record)}
    if record.get("pre_action_state_ref") or record.get("containment_verification"):
        checks["pre_action_state"] = check(record.get("pre_action_state_ref"))
    for i, row in enumerate(record["history"]):
        if row["action"] == "alert_deduplicated":
            label = f"history[{i}]"
            record["merged_selection_replay"][label] = "unavailable"
            checks[label] = check((row.get("origin") or {}).get("evidence"), row, label)
    record["evidence_checks"] = checks
    return (record["alert_count_matches_history"] and all(result == "match" for result in checks.values())
            and all(state == "match" for state in record["merged_selection_replay"].values())
            and record["selection_replay"] == "match" and record.get("scope_consistent") is not False
            and record.get("scope_audit_matches") is not False)
