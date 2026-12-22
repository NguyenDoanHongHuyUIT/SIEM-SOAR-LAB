"""Read-only delivery observations, SIEM trial evidence, peer links and scope sensitivity."""
import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from siemsoar.analysis import scope
from siemsoar.decision import playbooks
from siemsoar.decision.policy import policy_digest

from evaluation.evidence.correlation import correlate, evidence_reader
from evaluation.evidence.provenance import live_history
from evaluation.metrics import releases
from evaluation.metrics.trials import canary_ids
from evaluation.readiness import integrity
from evaluation.validation import _time, observed_release, validate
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


def trial_rates(labels):
    def ratio(event, other):
        count = len(labels.get(event, []))
        total = count + len(labels.get(other, []))
        return {"count": count, "trials": total, "rate": count / total if total else None}

    return {"detection": ratio("hit", "miss"), "benign_trigger": ratio("false_positive", "quiet")}


def rule_evidence(runs, trials, meta):
    """Keep releases separate. A wrapper ID alone does not establish the native signature."""
    eligible = {t["run_id"] for t in trials}
    index = defaultdict(list)
    rows, skipped = {}, Counter()
    for key, rule in meta.items():
        rid = str(rule.get("wazuh_rule_id") or rule["rule_id"])
        index[rid].append(key)
        rows[key] = {"current_state": rule["state"], "collector_id": rid, "releases": {},
                     "unverified": {}, "response": rule.get("response")}
    for run in runs:
        if run.get("run_id") not in eligible:
            continue
        sha, alerts = run.get("rules_release"), run.get("siem_alerts")
        files = releases.release_metadata(sha) if re.fullmatch("[0-9a-f]{40}", str(sha)) else None
        if not files:
            skipped["unknown_release"] += 1
            continue
        settle = run.get("settle_seconds")
        if not isinstance(alerts, list) or type(settle) is not int or not 1 <= settle <= 3600:
            skipped["missing_observation_window"] += 1
            continue
        # Match simulation.runner.in_window, including its clock-skew allowance.
        start = _time(run["started_at"]) - timedelta(seconds=5)
        stop = _time(run["ended_at"]) + timedelta(seconds=settle)
        if any(not isinstance(a, dict) or not str(a.get("rule_id")).isdigit() or not _time(a.get("timestamp"))
               or not start <= _time(a["timestamp"]) <= stop for a in alerts):
            skipped["invalid_observation"] += 1
            continue
        revision = observed_release(alerts, sha)["state"]
        seen = {str(a["rule_id"]) for a in alerts}
        for e in run["expect"]:
            if e.get("optional") or e["source"] not in {"wazuh", "suricata"}:
                continue
            rid = str(e["rule_id"])
            if len(index[rid]) != 1:
                skipped["ambiguous_or_unknown_id"] += 1
                continue
            key = index[rid][0]
            if meta[key]["engine"] != e["source"] or key + ".yml" not in files:
                skipped["unverified_mapping"] += 1
                continue
            if run["malicious"] and not e.get("false_positive") and e.get("siem_alert", True):
                label = "hit" if rid in seen else "miss"
            elif not run["malicious"] and e.get("false_positive"):
                label = "false_positive" if rid in seen else "quiet"
            else:
                continue
            # The manager tag identifies Wazuh XML, not the native Suricata engine or loaded SID.
            reason = "native_signature_unverified" if e["source"] == "suricata" else revision
            if reason == "match":
                labels = rows[key]["releases"].setdefault(sha, {})
            else:
                labels = rows[key]["unverified"].setdefault(sha, {}).setdefault(reason, {})
            labels.setdefault(label, []).append(run["run_id"])
    for row in rows.values():
        row["rates"] = {sha: trial_rates(labels) for sha, labels in row["releases"].items()}
    return {"rules": rows, "skipped": skipped}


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
    replay = correlate(cases, verify=evidence_reader(s3, args.verify_bucket), include_singletons=True)
    meta = rulesctl.load_metadata()
    validation = validate(cases, runs, canary_ids(meta))
    report = {"created_at": now.isoformat(), "minutes": args.minutes, "gap_seconds": args.gap_seconds,
              "deliveries": deliveries(cases, now, args.minutes), "integrity": receipts,
              "eligible_trials": len(validation["trials"]), "excluded": validation["exclusion_counts"],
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
