"""Read-only, run-level validation of SOAR case openings against recorded trial results."""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from itertools import combinations
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.evidence.correlation import _direct_links, correlate, evidence_reader  # noqa: E402
from evaluation.evidence.provenance import lineage, live_history  # noqa: E402
from evaluation.metrics.statistics import summary
from evaluation.metrics.trials import attribute, canary_ids, exclusion  # noqa: E402
from simulation.catalog import case_in_run, merged_in_run  # noqa: E402
from tools import rulesctl  # noqa: E402


def _time(value):
    try:
        stamp = datetime.fromisoformat(value)
        return stamp if stamp.utcoffset() is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def _key(row):
    return row.get("source"), str(row.get("rule_id"))


def _gate(run, canaries):
    if not isinstance(run.get("expect", []), list) or any(not isinstance(e, dict) for e in run.get("expect", [])):
        return "invalid_expectation"
    reason = exclusion(run)
    if reason:
        return reason
    start, end = _time(run.get("started_at")), _time(run.get("ended_at"))
    if not start or not end or not _time(run["predeclared"].get("recorded_at")) or end < start:
        return "invalid_bounds"
    if any(not isinstance(e.get(k, True), bool) for e in run["expect"]
           for k in ("case", "optional", "siem_alert", "false_positive")):
        return "invalid_expectation"
    if not run.get("target"):
        return "missing_target"
    observed = (run.get("result") or {}).get("observed_cases")
    if (not isinstance(observed, list) or not all(isinstance(x, str) for x in observed)
            or len(set(observed)) != len(observed)):
        return "missing_observation"
    keys = [_key(e) for e in run["expect"]]
    if any(rid in canaries for _, rid in keys):
        return "canary_rule"
    if len(set(keys)) != len(keys) or any(not s or r in {"", "None"} for s, r in keys):
        return "ambiguous_expectation"
    return None


def observed_release(alerts, published):
    """Wazuh group tags are observations, never a replacement for the S3 release pointer."""
    revisions = set()
    missing = conflicts = 0
    for alert in alerts:
        if not isinstance(alert, dict):
            conflicts += 1
            continue
        value = alert.get("rule_revision")
        valid = isinstance(value, str) and re.fullmatch("[a-f0-9]{7,40}", value)
        if alert.get("revision_conflict") or (value is not None and not valid):
            conflicts += 1
        elif not value:
            missing += 1
        else:
            revisions.add(value)
    if conflicts or len(revisions) > 1:
        state = "conflict"
    elif not revisions:
        state = "unavailable"
    elif not isinstance(published, str) or not re.fullmatch("[a-f0-9]{40}", published):
        state = "no_pointer"
    elif not published.startswith(next(iter(revisions))):
        state = "mismatch"
    elif missing:
        state = "incomplete"
    elif revisions != {published}:
        state = "prefix_only"
    else:
        state = "match"
    return {"state": state, "observed": sorted(revisions), "untagged": missing, "conflicts": conflicts}


def _trial(run, cases, runs, canaries):
    observed = set(run["result"]["observed_cases"])
    matched = defaultdict(list)
    for case in cases:
        if case.get("sample") or str(case.get("rule_id")) in canaries:
            if case["case_id"] in observed:
                return "sample_or_canary", []
            continue
        if not _time(case.get("created_at")):
            if case["case_id"] in observed or run["target"] in (
                    case.get("resource_id"), (case.get("resource") or {}).get("agent_name")):
                return "invalid_case_time", []
            continue
        if merged_in_run(case, run):
            return "merged_delivery", []
        listed = case["case_id"] in observed
        if listed != case_in_run(case, run):
            return "observation_mismatch", []
        if not listed:
            continue
        try:
            owner, _ = attribute(case, runs)
        except (ValueError, TypeError, KeyError):
            return "ambiguous_observation", []
        if (owner is not run or case.get("sample") is not False or lineage(case)["state"] == "conflict"
                or not case.get("source") or not case.get("rule_id")):
            return "ambiguous_observation", []
        targets = (case.get("resource_id"), (case.get("resource") or {}).get("agent_name"))
        if run["target"] not in targets:
            return "target_mismatch", []
        matched[_key(case)].append(case["case_id"])
    if sum(map(len, matched.values())) != len(observed):
        return "missing_case", []

    planned = {_key(e): e for e in run["expect"]}
    rows = []
    for source, rid in sorted(set(planned) | set(matched)):
        ids = sorted(matched[source, rid])
        exp = planned.get((source, rid))
        if exp and exp.get("case") is False:
            label = "shadow_violation" if ids else "shadow"
        elif not run["malicious"]:
            label = "fp" if ids else "no_opening"
        elif exp is None:
            label = "unplanned"
        elif exp.get("optional"):
            label = "optional"
        else:
            label = "tp" if ids else "fn"
        siem = None
        if (source in {"wazuh", "suricata"} and isinstance(run.get("siem_alerts"), list)
                and sum(k[1] == rid for k in planned) == 1 and exp and exp.get("siem_alert", True)):
            siem = any(str(a["rule_id"]) == rid for a in run["siem_alerts"])
        rows.append({"source": source, "rule_id": rid, "case_ids": ids, "label": label,
                     "siem_rule_seen": siem})
    return None, rows


def _latency(cases, canaries):
    values, skipped = defaultdict(list), Counter()
    for case in cases:
        if case.get("sample") is not False or str(case.get("rule_id")) in canaries:
            skipped["sample_unknown_or_canary"] += 1
            continue
        if not case.get("source") or lineage(case)["state"] == "conflict":
            skipped["unknown_or_conflict"] += 1
            continue
        event, created = _time(case.get("event_time")), _time(case.get("created_at"))
        if not event or not created:
            skipped["invalid_time"] += 1
        elif created < event:
            skipped["negative_delay"] += 1
        else:
            values[case["source"]].append((created - event).total_seconds())
    return {"seconds_by_source": {k: summary(v) for k, v in sorted(values.items())}, "excluded": skipped}


def response_intervals(cases, canaries):
    """Describe recorded transitions only. No assumption that isolated cases were attacks."""
    stages = ("case_created", "notified:approval", "decision:approval:approve", "status:ISOLATED")
    intervals = {"notification_to_approval": (1, 2), "approval_to_isolated": (2, 3), "opening_to_isolated": (0, 3)}
    values, excluded = defaultdict(list), Counter()
    for case in cases:
        if case.get("sample") is not False or str(case.get("rule_id")) in canaries:
            excluded["sample_unknown_or_canary"] += 1
            continue
        audit = case.get("audit") or []
        rows = [[row for row in audit if row.get("action") == stage] for stage in stages]
        if any(len(group) != 1 for group in rows):
            excluded["missing_or_multiple_stages"] += 1
            continue
        if (case.get("dry_run") is True or (rows[-1][0].get("detail") or {}).get("dry_run") is not False
                or any((row.get("detail") or {}).get("dry_run") is True for row in audit)):
            excluded["simulation_or_unknown"] += 1
            continue
        times = [_time(group[0].get("ts")) for group in rows]
        if not all(times) or sorted(times) != times:
            excluded["invalid_times"] += 1
            continue
        for name, (start, end) in intervals.items():
            values[name].append((times[end] - times[start]).total_seconds())
    return {"seconds": {key: summary(values[key]) for key in intervals}, "excluded": excluded}


def _pair_check(replay, rows, a, b, gap):
    if replay is None:
        return "not_requested"
    ids = {s: {cid for row in rows if row["label"] == "tp" and row["source"] == s
               for cid in row["case_ids"]} for s in (a, b)}
    groups = replay["groups"]
    verified = {row["case_id"] for g in groups for row in g["timeline"] if row["opening"]}
    for cid in sorted(ids[a]):
        result = _direct_links(groups, cid, gap)
        if any(link["opening"] and link["case_id"] in ids[b] for link in result["links"]):
            return "linked"
    return "no_direct_link" if (ids[a] | ids[b]) <= verified else "incomplete_evidence"


def validate(cases, runs, canaries, *, verify=None, gap=None):
    if verify is not None or gap is not None:
        if not callable(verify) or type(gap) is not int or gap < 0:
            raise ValueError("provide --verify-bucket and a non-negative --max-gap-seconds together")
    rejected, trials, totals, pairs = [], [], defaultdict(Counter), defaultdict(Counter)
    counts = Counter(r.get("run_id") for r in runs)
    for run in sorted(runs, key=lambda r: str(r.get("run_id"))):
        rid = run.get("run_id")
        reason = "duplicate_run" if counts[rid] > 1 else _gate(run, canaries)
        if not reason:
            reason, rows = _trial(run, cases, runs, canaries)
        if reason:
            item = {"run_id": rid, "reason": reason}
            # Diagnostic runs can establish release drift, but never contribute to detection rates.
            if reason == "pipeline_only" and run.get("siem_alerts"):
                item["rules_release"] = run.get("rules_release")
                item["wazuh_release"] = observed_release(run["siem_alerts"], item["rules_release"])
            rejected.append(item)
            continue
        trials.append({"run_id": rid, "recorded_at": run["predeclared"]["recorded_at"],
                       "started_at": run["started_at"], "ended_at": run["ended_at"],
                       "scenario": run.get("scenario"), "rules_release": run.get("rules_release"),
                       "wazuh_release": observed_release(run.get("siem_alerts") or [], run.get("rules_release")),
                       "malicious": run["malicious"], "rows": rows})
        expected, seen = set(), set()
        for row in rows:
            source, label = row["source"], row["label"]
            totals[source][label] += 1
            if label in {"tp", "fn"}:
                expected.add(source)
            if label == "tp":
                seen.add(source)
        replay = None
        if verify is not None and len(seen) >= 2:
            ids = {cid for row in rows if row["label"] == "tp" for cid in row["case_ids"]}
            replay = correlate([c for c in cases if c["case_id"] in ids], verify=verify, include_singletons=True)
        trials[-1]["pairs"] = []
        for a, b in combinations(sorted(expected), 2):
            pair = pairs[a, b]
            pair["expected_runs"] += 1
            state = _pair_check(replay, rows, a, b, gap) if {a, b} <= seen else "not_both_observed"
            trials[-1]["pairs"].append({"sources": [a, b], "state": state})
            pair[state] += 1
    sources = {}
    for source, bucket in sorted(totals.items()):
        tp, fn = bucket["tp"], bucket["fn"]
        sources[source] = {"counts": dict(bucket), "recall": tp / (tp + fn) if tp + fn else None}
    benign = [t for t in trials if not t["malicious"]]
    # On a benign trial every observed opening counts once per run, including shadow violations.
    noisy = sum(any(row["case_ids"] for row in t["rows"]) for t in benign)
    return {"schema": 1, "max_gap_seconds": gap, "runs_examined": len(runs), "excluded": rejected,
            "exclusion_counts": Counter(r["reason"] for r in rejected), "trials": trials,
            "case_openings_by_source": sources,
            "benign": {"runs": len(benign), "runs_with_fp": noisy, "fraction": noisy / len(benign) if benign else None},
            "co_observation": [{"sources": list(key), **value} for key, value in sorted(pairs.items())],
            "event_to_case": _latency(cases, canaries)}


def notification_context(cases, *, verify=None):
    """Describe recorded advice only. Never substitute a retrospective lookup or infer correctness."""
    from siemsoar.analysis import triage

    notifications = []
    sources = {}
    for case in cases:
        source = case.get("source")
        if source not in ("wazuh", "suricata", "guardduty"):
            source = "other"
        group = sources.setdefault(source, {"cases": 0, "input_quality": Counter(), "excluded": Counter(),
                                            "observed": Counter(), "linked_sources": Counter()})
        group["cases"] += 1
        quality = triage.quality(case)
        group["input_quality"][quality] += 1
        trace = case.get("decision_trace") or {}
        snapshot = trace.get("triage")
        reason = triage.replay(snapshot, source)
        if reason != "match":
            group["excluded"][reason] += 1
            continue
        if quality != "eligible" or snapshot["input_quality"] != quality:
            group["excluded"]["ineligible_or_changed"] += 1
            continue
        if not case.get("notified_at"):
            group["excluded"]["not_notified"] += 1
            continue
        audits = [(a.get("detail") or {}).get("trace") for a in case.get("audit") or [] if a.get("action") == "enriched"]
        if not audits or audits[-1] != trace:
            group["excluded"]["unverified_trace"] += 1
            continue
        request = (case.get("origin") or {}).get("requested_plan")
        available = (case.get("response_plan") or {}).get("type")
        plans = ("none", "ec2_isolate", "iam_key_disable")
        if request not in plans or available not in plans or trace.get("effective") != available:
            group["excluded"]["unverified_plan"] += 1
            continue
        notifications.append(case)
        group["observed"][(request, available, snapshot["recommendation"])] += 1
        asset = trace.get("asset_snapshot") or {}
        group.setdefault("asset_observations", Counter())[asset.get("state", "not_recorded")] += 1
        group["linked_sources"].update({row["source"] for row in snapshot["history"]["rows"]
                                        if row.get("source") in ("wazuh", "suricata", "guardduty") and row["source"] != source})
    for group in sources.values():
        group["compared"] = sum(group["observed"].values())
        group["observed"] = [{"requested": req, "available": action, "advice": advice, "cases": count}
                             for (req, action, advice), count in sorted(group["observed"].items())]
    result = {"scope": "recorded_notifications_only", "by_source": sources}
    if verify is not None:
        from evaluation.evidence.link_audit import audit_links
        result["link_audit"] = audit_links(cases, notifications, verify)
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--offline", nargs=2, type=Path, metavar=("CASES", "RUNS"))
    ap.add_argument("--prefix", default="siemsoar")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--verify-bucket")
    ap.add_argument("--max-gap-seconds", type=int)
    args = ap.parse_args(argv)
    if args.offline and args.verify_bucket:
        ap.error("offline reports cannot request S3 replay")
    if bool(args.verify_bucket) != (args.max_gap_seconds is not None) or (args.max_gap_seconds or 0) < 0:
        ap.error("provide --verify-bucket and a non-negative --max-gap-seconds together")
    verify = None
    if args.offline:
        cases, runs = (json.loads(path.read_bytes()) for path in args.offline)
    else:
        cases, runs = live_history(args.prefix)
        if args.verify_bucket:
            from siemsoar import aws
            verify = evidence_reader(aws.client("s3"), args.verify_bucket)
    canaries = canary_ids(rulesctl.load_metadata())
    report = validate(cases, runs, canaries, verify=verify, gap=args.max_gap_seconds)
    report["historical_response"] = response_intervals(cases, canaries)
    report["notification_context"] = notification_context(cases, verify=verify)
    report["input"] = "offline" if args.offline else "dynamodb"
    report["canary_rules"] = sorted(canaries)
    payload = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        with args.out.open("x", encoding="utf8") as stream:
            stream.write(payload + "\n")
    else:
        print(payload)


if __name__ == "__main__":
    main()
