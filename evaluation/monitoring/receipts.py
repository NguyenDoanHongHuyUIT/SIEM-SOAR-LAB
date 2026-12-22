"""Read-only notification audit. Channel acceptance is not proof of human receipt."""
import argparse
import json
from collections import Counter
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError
from siemsoar import aws
from siemsoar.analysis.explanation import decision_record, verify_evidence
from siemsoar.dispatch import execution_arn

from evaluation.evidence.provenance import live_history


def approval_path(client, machine, case):
    arn = case.get("execution_arn")
    if not arn or arn != execution_arn(machine, case["case_id"]):
        return "missing_or_mismatched_execution"
    try:
        pages = client.get_paginator("get_execution_history").paginate(executionArn=arn, includeExecutionData=False)
        enriched = False
        for page in pages:
            for event in page["events"]:
                name = event.get("stateEnteredEventDetails", {}).get("name")
                if name == "Enrich":
                    enriched = True
                elif name == "NotifyApproval":
                    return "entered" if enriched else "unexpected_order"
        return "not_observed"
    except (ClientError, BotoCoreError):
        return "unavailable"


def receipt(case, machine, bucket, client):
    audit = case.get("audit") or []
    record = decision_record(case, audit)
    verified = verify_evidence(record, bucket)
    channel = [r.get("detail") or {} for r in audit if r.get("action") == "notified:approval"]
    sent = {}
    for key in ("slack", "sns"):
        states = [c.get(key) for c in channel]
        sent[key] = True if any(v is True for v in states) else False if all(v is False for v in states) else None
    path = approval_path(client, machine, case)
    origin = case.get("origin") or {}
    lifecycle = (origin.get("selection") or {}).get("lifecycle")
    active = lifecycle == ["siemsoar_active"] if isinstance(lifecycle, list) and lifecycle else None
    checks = record["evidence_checks"]
    digests = Counter(v for k, v in checks.items() if k != "pre_action_state")
    linked = bool(active and case.get("sample") is False and case.get("dry_run") is False and verified
                  and path == "entered" and case.get("notified_at") and any(sent.values()))
    return {"created_at": case.get("created_at"), "status": case.get("status"), "active_group": active,
            "rule_revision": origin.get("rule_revision"), "alerts": case.get("alert_count"),
            "alert_digest_checks": digests, "selection_replay": record["selection_replay"],
            "evidence_verified": verified, "workflow": path,
            "channel_accepted": sent if channel else None, "linked_to_notification": linked}


def check(prefix, source, rule):
    cases, _ = live_history(prefix)
    config = aws.client("lambda").get_function_configuration(FunctionName=f"{prefix}-ingest")["Environment"]["Variables"]
    selected = [c for c in cases if c.get("source") == source and str(c.get("rule_id")) == rule]
    rows = [receipt(c, config["STATE_MACHINE_ARN"], config["EVIDENCE_BUCKET"], aws.client("stepfunctions"))
            for c in sorted(selected, key=lambda c: c["created_at"])]
    return {"scope": "historical_notifications_only", "source": source, "rule_id": rule, "cases": len(rows),
            "linked": sum(r["linked_to_notification"] for r in rows), "paths": Counter(r["workflow"] for r in rows),
            "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="siemsoar")
    parser.add_argument("--source", choices=["wazuh", "suricata"], required=True)
    parser.add_argument("--rule", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = check(args.prefix, args.source, args.rule)
    with args.out.open("x", encoding="utf8", newline="\n") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
