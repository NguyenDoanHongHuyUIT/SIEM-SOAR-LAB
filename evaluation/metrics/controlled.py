"""Contrast predeclared Wazuh rule observations. Never infer an endpoint from prose."""
import re
from collections import Counter, defaultdict

from evaluation.metrics.releases import release_metadata
from evaluation.metrics.statistics import clopper_pearson
from evaluation.metrics.trials import unique_collectors
from evaluation.validation import _time, observed_release


def validate_endpoint(scenarios, rule_id, meta):
    match = unique_collectors(meta).get(rule_id)
    if not match or match[1]["engine"] != "wazuh":
        raise ValueError("a unique Wazuh rule is required")
    if {s["malicious"] for s in scenarios.values()} != {True, False}:
        raise ValueError("both trial arms are required")
    for spec in scenarios.values():
        entries = [e for e in spec["expect"] if str(e["rule_id"]) == rule_id]
        if spec["malicious"]:
            if (len(entries) != 1 or entries[0]["source"] != "wazuh" or entries[0].get("optional")
                    or entries[0].get("false_positive") or not entries[0].get("siem_alert", True)):
                raise ValueError("rule is not required in every positive scenario")
        elif any(e["source"] != "wazuh" or not e.get("false_positive") for e in entries):
            raise ValueError("control conflicts with the negative endpoint")
    return match[0]


def _rate(count, total):
    return {"count": count, "trials": total, "fraction": count / total if total else None,
            "ci95": clopper_pearson(count, total)}


def controlled_detection(plan, report, runs, meta):
    from evaluation.metrics.detection import observation_error

    rule = plan.get("wazuh_rule")
    result = {"scope": "siem_rule_seen_once_per_run", "wazuh_rule": rule, "rates": None}
    if not rule:
        return {**result, "state": "no_structured_endpoint"}
    key = validate_endpoint(plan["scenarios"], rule, meta)
    by_id = {r["run_id"]: r for r in runs if r.get("run_id")}
    rejected, counts = Counter(), defaultdict(Counter)
    for trial in report["trials"]:
        run = by_id[trial["run_id"]]
        sha = run.get("rules_release")
        alerts = run.get("siem_alerts")
        error = observation_error(run)
        if error:
            rejected[error] += 1
            continue
        if not re.fullmatch("[0-9a-f]{40}", str(sha)) or key + ".yml" not in (release_metadata(sha) or set()):
            rejected["release_unverified"] += 1
            continue
        state = observed_release(alerts, sha)["state"]
        if state != "match":
            rejected["revision_" + state] += 1
            continue
        fired = any(str(a["rule_id"]) == rule for a in alerts)
        outcome = ("tp" if fired else "fn") if trial["malicious"] else ("fp" if fired else "tn")
        counts[sha][outcome] += 1
    result.update(excluded=rejected, counts_by_release=dict(counts))
    # Preserve older attempts in the report without treating them as failed repetitions of this plan.
    frozen = _time(plan["frozen_at"])
    disqualified = {row["run_id"] for row in report["excluded"]}
    invalid = any(run.get("run_id") in disqualified and run.get("scenario") in plan["scenarios"]
                  and (not _time(run.get("started_at")) or _time(run["started_at"]) >= frozen) for run in runs)
    if not report["counts_match"] or not report["local_workflow_matches"] or invalid:
        return {**result, "state": "protocol_incomplete"}
    if rejected or len(counts) != 1:
        return {**result, "state": "incomplete_or_mixed_evidence"}
    c = next(iter(counts.values()))
    pos, neg = c["tp"] + c["fn"], c["fp"] + c["tn"]
    if not pos or not neg:
        return {**result, "state": "missing_arm"}
    return {**result, "state": "measured", "rates": {"detection": _rate(c["tp"], pos),
            "miss": _rate(c["fn"], pos), "benign_trigger": _rate(c["fp"], neg)}}
