"""Read-only pipeline evidence and offline shadow review. No workflow dispatch."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from siemsoar.analysis import scope
from siemsoar.analysis.explanation import origin_of
from siemsoar.detection.schema import InvalidEvent, UnsupportedEvent, normalize_event
from siemsoar.util import parse_iso

from evaluation import ROOT
from evaluation.evaluate import attribution as attribute_case
from evaluation.evidence.correlation import correlate
from evaluation.evidence.provenance import alert_link, lineage, live_history
from evaluation.metrics.statistics import summary
from evaluation.metrics.trials import collector_id
from evaluation.monitoring.telemetry import delivery_health, read_metrics

CATALOG = (ROOT / "rules/reference/guardduty-finding-types.json").read_bytes()
ACTIVE = json.loads(CATALOG)["active"]


def detector(origin, manifests):
    source, rid = origin.get("source"), origin.get("rule_id")
    if source == "guardduty" and rid in ACTIVE:
        return {"kind": "native", "basis": "catalog_type"}
    revision = origin.get("rule_revision")
    hits = [m for m in manifests if revision and m.get("sha") == revision]
    if source not in ("suricata", "wazuh") or not rid or len(hits) != 1:
        return {"kind": "unknown", "basis": "no_unique_reference"}
    rules = [r for r in hits[0]["rules"]
             if collector_id(r) == str(rid)]
    if len(rules) != 1 or rules[0].get("engine") != source:
        return {"kind": "unknown", "basis": "no_unique_mapping"}
    rule = rules[0]
    selection = origin.get("selection") or {}
    sid = selection.get("signature_id")
    if (selection.get("rejected") not in (None, "inactive_rule") or selection.get("lifecycle") != ["siemsoar_" + rule["state"]]
            or selection.get("response_groups") != ["resp_" + rule["response"]]
            or (source == "suricata" and (not sid or str(sid) != str(rule["rule_id"])))
            or rule.get("origin") not in ("project", "et-open")):
        return {"kind": "unknown", "basis": "inconsistent_or_missing_fields"}
    return {"kind": rule["origin"], "basis": "supplied_manifest", "revision": revision,
            "id": rule["id"], "wraps": rule.get("wraps", []), "signature_id": sid}


def shadow(rows, manifests, recorded):
    results = []
    for i, row in enumerate(rows):
        try:
            alert = normalize_event(row.get("event") if isinstance(row, dict) else None)
        except (InvalidEvent, UnsupportedEvent):
            results.append({"index": i, "state": "invalid_event"})
            continue
        origin = origin_of(alert, None)
        key = alert_link({"origin": origin}, None)["delivery_hash"]
        facts = row.get("facts") or {}
        if not isinstance(facts, dict):
            raise ValueError(f"facts must be an object at index {i}")
        decision = scope.evaluate(alert["response_plan"], facts, sample=alert["sample"])
        results.append({"index": i, "delivery_hash": key, "detector": detector(origin, manifests),
                        "sample": alert["sample"], "severity_native": origin.get("severity_native"),
                        "selection": origin.get("selection"), "requested": origin["requested_plan"],
                        "run_id_conflict": origin["run_id_conflict"], "policy_sha256": origin["policy_sha256"],
                        "facts_source": "supplied" if facts else "absent", "decision": decision})
    expected = Counter(r["delivery_hash"] for r in results if r.get("delivery_hash"))
    for result in results:
        if "state" in result:
            continue
        key = result["delivery_hash"]
        if recorded is None:
            result["state"] = "no_history"
        elif expected[key] > 1 or recorded[key] > 1:
            result["state"] = "ambiguous"
        else:
            result["state"] = "observed_id" if recorded[key] else "not_observed"
    return {"states": Counter(r["state"] for r in results), "rows": results}


def report(cases=None, runs=(), manifests=(), events=None):
    deliveries = Counter() if cases is not None else None
    details, stages, latest, delays = [], Counter(), {}, []
    for case in cases or ():
        history = case.get("audit", [])
        chain = lineage(case)
        records = [case] + [a.get("detail") or {} for a in history if a.get("action") == "alert_deduplicated"]
        alerts = []
        for record, link in zip(records, chain["links"], strict=True):
            origin = record.get("origin") or {}
            match = detector({**origin, "source": link["source"], "rule_id": link["rule_id"]}, manifests)
            if any(origin.get(k) is not None and origin[k] != link[k] for k in ("source", "rule_id")):
                match = {"kind": "unknown", "basis": "inconsistent_or_missing_fields"}
            alerts.append({"source": link["source"], "rule_id": link["rule_id"],
                           "delivery_hash": link["delivery_hash"], "detector": match,
                           "policy_sha256": origin.get("policy_sha256"), "requested": origin.get("requested_plan"),
                           "selection": origin.get("selection"), "severity_native": origin.get("severity_native"),
                           "revision": origin.get("rule_revision"), "run_id_conflict": origin.get("run_id_conflict")})
            if link["delivery_hash"]:
                deliveries[link["delivery_hash"]] += 1
        for item in history:
            action = item.get("action")
            if action:
                stages[action] += 1
                ts = parse_iso(item.get("ts"))
                if ts and (action not in latest or ts > latest[action]):
                    latest[action] = ts
        created, start = (parse_iso(case.get(k)) for k in ("created_at", "event_time"))
        delay = (created - start).total_seconds() if created and start else None
        if delay is not None and delay >= 0:
            delays.append(delay)
        attribution = attribute_case(case, runs)
        details.append({"case_id": case["case_id"], "status": case.get("status"), "alerts": alerts,
                        "opening_origin": {k: attribution[k] for k in ("kind", "basis")},
                        "event_to_case_seconds": delay, "lineage": chain["state"],
                        "execution_recorded": bool(case.get("execution_arn")),
                        "decision_trace": case.get("decision_trace")})
    alerts = [a for c in details for a in c["alerts"]]
    history = {"correlation": correlate(cases or []), "cases": len(details), "alerts": len(alerts),
               "opening_origins": Counter(c["opening_origin"]["kind"] for c in details),
               "detectors": Counter(a["detector"]["kind"] for a in alerts),
               "missing_delivery_id": sum(not a["delivery_hash"] for a in alerts),
               "duplicate_ids": sum(n > 1 for n in deliveries.values()) if deliveries else 0,
               "decision_traces": sum(bool(c["decision_trace"]) for c in details),
               "audit_counts": stages, "last_audit": {k: t.isoformat() for k, t in latest.items()},
               "event_to_case_seconds": summary(delays), "details": details}
    return {"catalog_sha256": hashlib.sha256(CATALOG).hexdigest(),
            "history": history if cases is not None else None,
            "shadow": shadow(events, manifests, deliveries) if events is not None else None}


def review_dlq(export, history):
    """Compare exported SQS messages with delivery IDs. No trust in attributes, no automatic replay."""
    messages = export.get("Messages", []) if isinstance(export, dict) else None
    if not isinstance(messages, list):
        raise ValueError("expected SQS Messages array")
    recorded = {}
    for case in history["details"]:
        for alert in case["alerts"]:
            if key := alert["delivery_hash"]:
                recorded.setdefault(key, []).append(case)
    rows = []
    for i, message in enumerate(messages):
        row = {"index": i, "attribute_hint": "unknown", "state": "invalid_event"}
        rows.append(row)
        if not isinstance(message, dict):
            continue
        attrs = message.get("MessageAttributes")
        if isinstance(attrs, dict):
            bridge = {"RULE_ARN", "ERROR_CODE"} <= attrs.keys()
            function = {"RequestID", "ErrorCode"} <= attrs.keys()
            if bridge != function:
                row["attribute_hint"] = "eventbridge" if bridge else "lambda"
        try:
            event = json.loads(message["Body"])
            alert = normalize_event(event)
            key = alert_link({"origin": origin_of(alert, None)}, None)["delivery_hash"]
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            continue
        row.update(delivery_hash=key, sample=alert.get("sample"), state="not_observed" if key else "missing_id")
    counts = Counter(r["delivery_hash"] for r in rows if r.get("delivery_hash"))
    for row in rows:
        key = row.get("delivery_hash")
        if not key:
            continue
        matches = recorded.get(key, [])
        if counts[key] > 1 or len(matches) > 1:
            row["state"] = "ambiguous"
        elif matches:
            case = matches[0]
            row.update(state="conflict" if case["lineage"] == "conflict" else "observed_id",
                       case_id=case["case_id"], execution_recorded=case["execution_recorded"], status=case["status"])
    return {"states": Counter(row["state"] for row in rows), "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--cases", type=Path)
    parser.add_argument("--runs", type=Path)
    parser.add_argument("--events", type=Path)
    parser.add_argument("--dlq-export", type=Path, help="inspect a local SQS response against case history")
    parser.add_argument("--manifest", action="append", type=Path, default=[])
    parser.add_argument("--workflows", action="store_true", help="compare live cases to Step Functions executions")
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if not (args.live or args.cases or args.events) or (args.runs and not args.cases):
        parser.error("provide --live, --cases [--runs] or --events")
    if args.workflows and not args.live:
        parser.error("--workflows requires --live")
    if args.dlq_export and not (args.live or args.cases):
        parser.error("--dlq-export requires --live or --cases")
    if not 1 <= args.minutes <= 1440:
        parser.error("--minutes must be between 1 and 1440")

    def read(path):
        return json.loads(path.read_bytes()) if path else None

    cases, runs = read(args.cases), read(args.runs) or []
    if args.live:
        from siemsoar import aws
        from siemsoar.config import settings

        cases, runs = live_history()
    result = report(cases, runs, [read(m) for m in args.manifest], read(args.events))
    if args.live:
        if args.workflows:
            from evaluation.monitoring.workflows import reconcile
            result["workflows"] = reconcile(aws.client("stepfunctions"), settings().name_prefix, cases)
        result["delivery"] = delivery_health(aws.client("events"), aws.client("lambda"), aws.client("sqs"),
                                             settings().name_prefix)
        result["metrics"] = read_metrics(aws.client("cloudwatch"), settings().name_prefix, args.minutes)
    if args.dlq_export:
        if args.out and args.out.resolve() == args.dlq_export.resolve():
            parser.error("output would overwrite the queue export")
        result["dlq_review"] = review_dlq(read(args.dlq_export), result["history"])
    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)


if __name__ == "__main__":
    main()
