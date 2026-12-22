"""Prepare and check a frozen experiment protocol. Does not execute any scenario."""
import argparse
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from siemsoar.decision.playbooks import revision

from evaluation.evidence.provenance import live_history
from evaluation.metrics.controlled import controlled_detection, validate_endpoint
from evaluation.metrics.trials import canary_ids
from evaluation.validation import validate
from simulation.catalog import load_scenarios
from tools import rulesctl


def digest(value):
    return hashlib.sha256(json.dumps(value, default=str, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def catalog():
    options = {}
    for key, spec in sorted(load_scenarios().items()):
        if (spec["kind"] in {"robustness", "guardduty_sample"} or spec.get("canary")
                or spec.get("evaluation_scope", "detection") != "detection"
                or not spec.get("expect") or key.startswith(("host-canary-", "host-health-"))):
            continue
        options[key] = {"kind": spec["kind"], "malicious": spec["malicious"], "expect": spec["expect"],
                        "techniques": spec.get("techniques") or [], "target_role": spec.get("target"),
                        "settle_seconds": spec.get("settle_seconds", 120),
                        "scenario_sha256": digest({k: v for k, v in spec.items() if k != "_file"})}
    return options


def freeze(options, selection, hypothesis, repetitions, gap, rationale):
    if (not hypothesis.strip() or not rationale.strip() or repetitions < 1 or gap < 0
            or len(set(selection)) != len(selection) or not set(selection) <= options.keys()):
        raise ValueError("invalid trial design or scenario selection")
    chosen = {k: options[k] for k in selection}
    if {s["malicious"] for s in chosen.values()} != {True, False}:
        raise ValueError("select both a positive and a benign control")
    return {"schema": 1, "frozen_at": datetime.now(UTC).isoformat(), "hypothesis": hypothesis,
            "gap_seconds": gap, "gap_rationale": rationale, "repetitions": repetitions,
            "workflow_sha256": revision(), "scenarios": chosen}


def observation_summary(trials, runs, scenarios):
    """Count recorded alert rows separately from opened cases. Missing lists never imply silence."""
    by_id = {r["run_id"]: r for r in runs if r.get("run_id")}
    result = {}
    for name in scenarios:
        group = [t for t in trials if t["scenario"] == name]
        counts = Counter()
        observed = 0
        for t in group:
            alerts = by_id[t["run_id"]].get("siem_alerts")
            if not isinstance(alerts, list) or any(not isinstance(a, dict) or not a.get("rule_id") for a in alerts):
                continue
            observed += 1
            counts.update(str(a["rule_id"]) for a in alerts)
        result[name] = {
            "eligible_runs": len(group), "runs_with_alert_list": observed,
            "observed_rows_by_rule_id": dict(sorted(counts.items())) if observed else None,
            "case_openings": sum(len(row["case_ids"]) for t in group for row in t["rows"]) if group else None,
            "release_states": dict(Counter(t["wazuh_release"]["state"] for t in group)),
        }
    return result


def assess(plan, cases, runs, canaries, verify=None):
    frozen = datetime.fromisoformat(plan["frozen_at"])
    if frozen.utcoffset() is None or plan.get("schema") != 1:
        raise ValueError("invalid plan time or schema")
    selected, rejected = set(), []
    counts = Counter(r.get("run_id") for r in runs)
    for run in runs:
        name = run.get("scenario")
        if name not in plan["scenarios"]:
            continue
        spec = plan["scenarios"][name]
        recorded = (run.get("predeclared") or {}).get("recorded_at")
        try:
            before = datetime.fromisoformat(recorded)
            eligible = before.utcoffset() is not None and frozen < before
        except (TypeError, ValueError):
            eligible = False
        if not eligible:
            reason = "no_later_commitment"
        elif counts[run.get("run_id")] != 1:
            reason = "duplicate_run"
        elif any(run.get(k) != spec[k] for k in ("kind", "malicious", "expect", "techniques", "settle_seconds")):
            reason = "protocol_mismatch"
        else:
            selected.add(run["run_id"])
            continue
        rejected.append({"run_id": run.get("run_id"), "reason": reason})
    # Keep all runs for attribution so excluding a competing run cannot manufacture a match.
    scoped = [r if r.get("run_id") in selected else {**r, "evaluation_scope": "outside_protocol"} for r in runs]
    report = validate(cases, scoped, canaries, verify=verify, gap=plan["gap_seconds"] if verify else None)
    report["observations"] = observation_summary(report["trials"], runs, plan["scenarios"])
    valid = Counter(r["scenario"] for r in report["trials"])
    rejected.extend(r for r in report["excluded"] if r["run_id"] in selected)
    report.pop("event_to_case")  # that measurement covers all historical cases
    report["excluded"] = rejected
    report["exclusion_counts"] = Counter(r["reason"] for r in rejected)
    report["runs_examined"] = len(rejected) + len(report["trials"])
    report["repetitions"] = {k: {"planned": plan["repetitions"], "eligible": valid[k]} for k in plan["scenarios"]}
    report["counts_match"] = all(valid[k] == plan["repetitions"] for k in plan["scenarios"])
    report["local_workflow_matches"] = revision() == plan["workflow_sha256"]
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    actions = ap.add_subparsers(dest="command", required=True)
    actions.add_parser("catalog")
    pin = actions.add_parser("freeze")
    pin.add_argument("--scenario", action="append", required=True)
    pin.add_argument("--hypothesis", required=True)
    pin.add_argument("--wazuh-rule", help="require this rule on positives and silence on all benign controls")
    pin.add_argument("--repetitions", type=int, required=True)
    pin.add_argument("--gap-seconds", type=int, required=True)
    pin.add_argument("--rationale", required=True)
    read = actions.add_parser("assess")
    read.add_argument("--plan", type=Path, required=True)
    read.add_argument("--sha256", required=True)
    read.add_argument("--bucket")
    args = ap.parse_args(argv)
    options = catalog()
    if args.command == "catalog":
        result = options
    elif args.command == "freeze":
        result = freeze(options, args.scenario, args.hypothesis, args.repetitions, args.gap_seconds, args.rationale)
        if args.wazuh_rule:
            validate_endpoint(result["scenarios"], args.wazuh_rule, rulesctl.load_metadata())
            result["wazuh_rule"] = args.wazuh_rule
    else:
        content = args.plan.read_bytes()
        if hashlib.sha256(content).hexdigest() != args.sha256.lower():
            ap.error("plan digest mismatch")
        plan = json.loads(content)
        if not plan.get("scenarios") or any(options.get(k) != v for k, v in plan["scenarios"].items()):
            ap.error("scenario definitions changed or missing")
        from siemsoar import aws

        from evaluation.evidence.correlation import evidence_reader
        cases, runs = live_history()
        meta = rulesctl.load_metadata()
        canaries = canary_ids(meta)
        verify = evidence_reader(aws.client("s3"), args.bucket) if args.bucket else None
        result = assess(plan, cases, runs, canaries, verify)
        result["controlled_detection"] = controlled_detection(plan, result, runs, meta)
        if args.bucket:
            from evaluation.metrics.pipeline import source_overlap
            from evaluation.readiness import integrity

            ids = {cid for trial in result["trials"] for row in trial["rows"] for cid in row["case_ids"]}
            receipts = integrity(cases, aws.client("s3"), args.bucket) if ids else {"rows": []}
            openings = {r["case_id"] for r in receipts["rows"] if r["opening"] and r["state"] == "verified"}
            result["source_overlap"] = source_overlap(result["trials"], openings)
        result["plan_sha256"] = args.sha256.lower()
    content = json.dumps(result, ensure_ascii=False, indent=2).encode()
    with args.out.open("xb") as stream:
        stream.write(content)
    print(hashlib.sha256(content).hexdigest())


if __name__ == "__main__":
    main()
