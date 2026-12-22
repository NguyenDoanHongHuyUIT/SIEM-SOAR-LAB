"""Read-only delivery observations, SIEM trial evidence, peer links and scope sensitivity."""
import argparse
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from siemsoar.analysis import scope
from siemsoar.decision import playbooks
from siemsoar.decision.policy import policy_digest

from evaluation.evidence.correlation import correlate
from evaluation.evidence.provenance import live_history
from evaluation.intel.identity import IdentityReplay, coverage
from evaluation.metrics.detection import rule_evidence
from evaluation.metrics.pipeline import pipeline_times, source_overlap
from evaluation.metrics.trials import canary_ids
from evaluation.readiness import integrity
from evaluation.validation import _time, validate
from tools import rulesctl


def deliveries(cases, now, minutes):
    counts = defaultdict(Counter)
    latest = {}
    for case in cases:
        entries = [(case, case.get("created_at"))]
        entries.extend((a.get("detail") or {}, a.get("ts")) for a in case.get("audit") or []
                       if a.get("action") == "alert_deduplicated")
        for record, stamp in entries:
            origin = record.get("origin") or {}
            source = origin.get("source") or record.get("source")
            if source not in {"wazuh", "suricata", "guardduty"} or record.get("source", source) != source:
                source = "unknown"
            when = _time(stamp)
            if not when or when > now:
                counts[source]["invalid_time"] += 1
                continue
            if when < now - timedelta(minutes=minutes):
                continue
            entity = origin.get("entity") or {}
            if case.get("sample") or entity.get("sample"):
                label = "sample"
            elif case.get("run_id") or entity.get("run_hash"):
                label = "trial"
            elif entity.get("sample") is False and case.get("sample") is False and not origin.get("run_id_conflict"):
                label = "unmarked"
            else:
                label = "unknown_origin"
            counts[source][label] += 1
            latest[source] = max(when, latest.get(source, when))
    return {s: {"counts": counts[s], "last_delivery": latest[s].isoformat() if s in latest else None,
                "state": "observed" if s in latest else "no_observed_delivery"}
            for s in sorted({"wazuh", "suricata", "guardduty", *counts})}


def simulate(case, verified, zone=None, prefix=None):
    row = {"case_id": case["case_id"], "state": "insufficient_evidence"}
    if (not verified or case.get("run_id") or playbooks.preview(case)["state"] != "matched"
            or not scope.consistent(case, policy_digest())):
        return row
    plan = case["response_plan"]
    obs = {x["field"]: x["observation"] for x in case["decision_trace"]["checks"]}
    facts = scope.derive(plan, obs)
    if "workload" in facts and zone:
        facts["workload"] = obs["workload"]["value"] == zone
    elif "allowed_prefix" in facts and prefix:
        facts["allowed_prefix"] = plan["params"]["user_name"].startswith(prefix)
    else:
        return {**row, "state": "not_applicable"}
    result = scope.evaluate(plan, facts)
    return {**row, "state": "compared", "original": plan["type"], "candidate": result["effective"],
            "reason": result["reason"], "necessity": result["necessity"]}


def hunt(replay, verified, gap):
    """Direct pairs only. Never join across assets, simulations, or intermediary events."""
    if replay["mode"] != "s3_detail_replay":
        raise ValueError("source replay required")
    for group in replay["groups"]:
        if group.get("run_hash"):
            continue
        rows = sorted((r for r in group["timeline"] if r.get("peer_hash") and r["delivery_hash"] in verified),
                      key=lambda r: r["event_time"])
        for i, left in enumerate(rows):
            for j in range(i + 1, len(rows)):
                right = rows[j]
                delta = (_time(right["event_time"]) - _time(left["event_time"])).total_seconds()
                if delta > gap:
                    break
                if left["source"] != right["source"] and left["peer_hash"] == right["peer_hash"]:
                    yield {"entity_hash": group["entity_hash"], "seconds": delta, "left": left, "right": right}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify-bucket", required=True)
    ap.add_argument("--minutes", type=int, required=True)
    ap.add_argument("--gap-seconds", type=int, required=True)
    ap.add_argument("--workload-zone")
    ap.add_argument("--iam-prefix")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.minutes <= 0 or args.gap_seconds < 0 or any(
            s is not None and not s.strip() for s in (args.workload_zone, args.iam_prefix)):
        ap.error("invalid observation window, gap or empty candidate")
    from siemsoar import aws
    cases, runs = live_history()
    now = datetime.now(UTC)
    s3 = aws.client("s3")
    receipts = integrity(cases, s3, args.verify_bucket)
    verified = {r["delivery_hash"] for r in receipts["rows"] if r["state"] == "verified"}
    openings = {r["case_id"] for r in receipts["rows"] if r["opening"] and r["state"] == "verified"}
    reader = IdentityReplay(s3, args.verify_bucket)
    replay = correlate(cases, verify=reader, include_singletons=True)
    meta = rulesctl.load_metadata()
    canaries = canary_ids(meta)
    validation = validate(cases, runs, canaries)
    report = {"created_at": now.isoformat(), "minutes": args.minutes, "gap_seconds": args.gap_seconds,
              "deliveries": deliveries(cases, now, args.minutes), "integrity": receipts,
              "eligible_trials": len(validation["trials"]), "excluded": validation["exclusion_counts"],
              "identity_coverage": coverage(cases, replay, verified, reader),
              "pipeline_times": pipeline_times(cases, runs, receipts, canaries, now),
              "source_overlap": source_overlap(validation["trials"], openings),
              "detection": rule_evidence(runs, validation["trials"], meta),
              "missing_execution_reference": [c["case_id"] for c in cases if not c.get("execution_arn")],
              "peer_pairs": list(hunt(replay, verified, args.gap_seconds)), "policy_sha256": policy_digest()}
    if args.workload_zone or args.iam_prefix:
        report["candidate"] = {"zone": args.workload_zone, "prefix": args.iam_prefix}
        report["simulation"] = [simulate(c, c["case_id"] in openings, args.workload_zone, args.iam_prefix)
                                for c in cases]
    with args.out.open("x", encoding="utf8") as f:
        json.dump(report, f, indent=2)
    print(json.dumps({"cases": len(cases), "eligible_trials": report["eligible_trials"],
                      "integrity": receipts["counts"], "pairs": len(report["peer_pairs"]),
                      "missing_execution_reference": len(report["missing_execution_reference"])}))


if __name__ == "__main__":
    main()
