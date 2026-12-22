"""Historical pipeline measurements. No verdicts or attribution of causality."""
import re
from collections import Counter, defaultdict

from evaluation.metrics.statistics import summary
from evaluation.validation import _time
from simulation.catalog import case_in_run

STAGES = ("case_created", "enriched", "notified:approval")
SOURCES = {"wazuh", "suricata", "guardduty"}


def _measure(case, state, canaries, now):
    source = case.get("source")
    origin = case.get("origin") or {}
    entity = origin.get("entity") or {}
    if case.get("sample") is not False or entity.get("sample") is True:
        return "sample_or_unknown"
    if str(case.get("rule_id")) in canaries:
        return "canary"
    if case.get("run_id") or origin.get("run_id_conflict") or entity.get("run_hash"):
        return "trial_or_conflict"
    audit = case.get("audit") or []
    if case.get("dry_run") is True or any((a.get("detail") or {}).get("dry_run") is True for a in audit):
        return "dry_run"
    if source not in SOURCES or not case.get("rule_id"):
        return "unknown_source_or_rule"
    stages = [[a for a in audit if a.get("action") == stage] for stage in STAGES]
    for stage, rows in zip(STAGES, stages, strict=True):
        if len(rows) != 1:
            return ("missing_" if not rows else "multiple_") + stage
    opened, enriched, notified = [rows[0] for rows in stages]
    start = opened.get("detail") or {}
    if start.get("source") != source or start.get("rule_id") != case["rule_id"]:
        return "creation_conflict"
    sent = notified.get("detail") or {}
    channels = [key for key in ("slack", "sns") if sent.get(key) is True]
    if not channels:
        return "no_confirmed_channel"
    created = _time(case.get("created_at"))
    first, middle, last = [_time(a.get("ts")) for a in (opened, enriched, notified)]
    if not all((created, first, middle, last)) or not created <= first <= middle <= last <= now:
        return "invalid_stage_times"
    seconds = {"creation_audit_to_enriched": (middle - first).total_seconds(),
               "enriched_to_notification_audit": (last - middle).total_seconds(),
               "creation_audit_to_notification_audit": (last - first).total_seconds()}
    row = {"case_id": case["case_id"], "source": source, "receipt": state, "channels": channels,
           "seconds": seconds, "scope": "audit_only"}
    if state == "verified" and case.get("dry_run") is False and entity.get("sample") is False:
        event = _time(case.get("event_time"))
        if not event or event > created:
            return "invalid_source_time"
        row["scope"] = "verified_opening"
        seconds.update(event_to_creation_audit=(first - event).total_seconds(),
                       event_to_notification_audit=(last - event).total_seconds())
    return row


def _context(case, runs, listed):
    if case["case_id"] in listed:
        return "listed_by_runner"
    try:
        if any(case_in_run(case, run) for run in runs):
            return "possible_trial"
    except (ValueError, TypeError, OverflowError):
        return "unknown"
    return "no_recorded_overlap"


def pipeline_times(cases, runs, receipts, canaries, now):
    """Keep legacy and unknown-mode timings out of the verified event cohort."""
    states = {r["case_id"]: r["state"] for r in receipts["rows"] if r["opening"]}
    listed = {cid for run in runs for cid in ((run.get("result") or {}).get("observed_cases") or [])}
    ids = Counter(c["case_id"] for c in cases)
    rows, excluded = [], Counter()
    groups = defaultdict(lambda: defaultdict(list))
    for case in cases:
        key = case["case_id"]
        if ids[key] != 1:
            excluded["duplicate_case"] += 1
            continue
        row = _measure(case, states.get(key, "missing"), canaries, now)
        if isinstance(row, str):
            excluded[row] += 1
            continue
        row["context"] = _context(case, runs, listed)
        rows.append(row)
        for metric, value in row["seconds"].items():
            groups[row["scope"], row["source"], row["context"]][metric].append(value)
    return {"scope": "all_history_complete_openings", "examined": len(cases), "excluded": excluded,
            "rows": rows, "groups": [{"scope": scope, "source": source, "context": context,
                                      "seconds": {k: summary(values) for k, values in metrics.items()}}
                                     for (scope, source, context), metrics in sorted(groups.items())]}


def source_overlap(trials, verified):
    """One vote per required source per validated trial. Group by the predeclared comparison."""
    groups, excluded = {}, Counter()
    for trial in trials:
        rows = [r for r in trial["rows"] if r["label"] in ("tp", "fn")]
        required = {r["source"] for r in rows}
        revision = trial.get("rules_release")
        if trial["malicious"] is not True or len(required) < 2:
            excluded["no_joint_positive_expectation"] += 1
            continue
        if not required <= SOURCES or not trial.get("scenario") or not re.fullmatch("[0-9a-f]{40}", revision or ""):
            excluded["unknown_comparison"] += 1
            continue
        hits = [r for r in rows if r["label"] == "tp"]
        if any(not r["case_ids"] or not set(r["case_ids"]) <= verified for r in hits):
            excluded["unverified_opening"] += 1
            continue
        observed = {r["source"] for r in hits}
        rules = tuple(sorted((r["source"], r["rule_id"]) for r in rows))
        key = (trial["scenario"], revision, rules)
        group = groups.setdefault(key, {"scenario": trial["scenario"], "published_release": revision,
                                        "required_rules": rules, "runs": [], "sources": {
                                            s: {"sole": 0, "shared": 0, "absent": 0} for s in sorted(required)}})
        group["runs"].append({"run_id": trial["run_id"], "observed": sorted(observed)})
        for source, counts in group["sources"].items():
            outcome = "absent" if source not in observed else "sole" if len(observed) == 1 else "shared"
            counts[outcome] += 1
    return {"scope": "required_case_openings_only", "excluded": excluded, "groups": list(groups.values())}
