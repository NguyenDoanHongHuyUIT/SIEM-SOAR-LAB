"""Turn stored cases + simulation runs into the proposal's evaluation metrics (chapter 6.2).

Ground truth comes from the runs (simulation/runner.py): what was executed, on which target, when, whether it was
malicious, and which rules were expected. Two layers are scored separately, because they fail for different reasons:

  * detection layer (`detection_quality`): the SIEMSOAR alerts Wazuh raised on the target during each run
    (`run.siem_alerts`, every lifecycle state). TP = expected rule alerted in a malicious run, FN = it did not,
    FP = any alert in a benign run that the run did not list as a lifecycle check. This is what decides whether a shadow
    rule may be promoted.
  * case layer (`rule_quality`): the cases the SOAR opened. A case is joined to a run by run_id, or by target + time
    window (catalog.case_in_run). FN is split into `fn_detection` (the rule never alerted) and `fn_pipeline` (it
    alerted but no case was opened), so a broken integration is not blamed on the rule.

Cases closed by the simulation's own ground truth (`sim:ground-truth`) are never counted as human feedback.

  python -m evaluation.evaluate [--prefix siemsoar] [--out reports] [--days 30] [--since ISO]
                                [--offline cases.json runs.json]

The baseline (manual response) is measured from CloudTrail only (evaluation/monitoring/sources.py); there is no input for
self-reported stopwatch times.

compute_metrics() is pure (lists in, dict out) so it is unit tested without AWS.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import evaluation  # noqa: F401 - initialize checkout paths for direct script execution

from siemsoar.decision.approval import reviewed  # noqa: E402
from siemsoar.util import parse_iso  # noqa: E402

from evaluation import ROOT as ROOT  # noqa: E402
from evaluation.evidence.provenance import lineage, live_history, trace  # noqa: E402
from evaluation.evidence.provenance import read_history as read_history
from evaluation.metrics import UNKNOWN_PLAN  # noqa: E402
from evaluation.metrics.markdown import render_markdown  # noqa: E402
from evaluation.metrics.releases import release_metadata, rule_was_deployed  # noqa: E402
from evaluation.metrics.statistics import _with_intervals, percentile, summary  # noqa: E402
from evaluation.metrics.statistics import clopper_pearson as clopper_pearson
from evaluation.metrics.trials import attribute, canary_ids, exclusion, execution_failed, expectation_state  # noqa: E402
from simulation.catalog import SIM_ACTOR_RE, case_in_run, merged_in_run  # noqa: E402

GROUND_TRUTH_ACTOR = "sim:ground-truth"


def manual_steps(case: dict) -> int:
    """Human decisions this case actually needed, read from its own timestamps (approval gate, restore gate)."""
    return sum(1 for key in ("approved_at", "restoring_at", "dismissed_at", "acknowledged_at") if case.get(key))


def _human_fp(case: dict) -> bool:
    return reviewed(case) and case.get("verdict") == "false_positive"


def classify(cases: list[dict], runs: list[dict], canary_rules: frozenset[str] = frozenset()) -> dict:
    """Case-layer labelling against the runs' ground truth. Returns per-rule counters and per-case labels.

    Not evidence: GuardDuty sample findings (`sample: true`), cases of runs whose execution failed, runs scoped
    `pipeline_only`, and robustness runs (they test the workflow with scripted decisions and injected faults).
    `canary_rules` (metadata `canary: true`) detect a marker the simulation writes itself: reported separately, never
    counted as TP/FP/FN.
    """
    rules: dict[str, dict] = {}
    labels: dict[str, str] = {}
    canary = {"rules": sorted(canary_rules), "expected": 0, "observed": 0}

    def bucket(rule_id: str) -> dict:
        return rules.setdefault(rule_id, {"tp": 0, "fp": 0, "fn": 0, "fn_detection": 0, "fn_pipeline": 0,
                                          "fn_unverified": 0, "shadow_violation": 0, "shadow_ok": 0,
                                          "shadow_missed": 0, "shadow_unverified": 0, "human_fp": 0,
                                          "unplanned": 0, "unlabelled": 0, "tp_merged": 0})

    rejected = {r["run_id"]: exclusion(r) for r in runs}
    matched: set[tuple[str, str]] = set()
    for c in cases:
        if c.get("sample"):
            labels[c["case_id"]] = "sample"
            continue
        run, exp = attribute(c, runs)
        if str(c["rule_id"]) in canary_rules:
            labels[c["case_id"]] = "canary"
            if run and exp and (run["run_id"], str(exp["rule_id"])) not in matched:
                matched.add((run["run_id"], str(exp["rule_id"])))
                canary["observed"] += 1
            continue
        if run and rejected[run["run_id"]] in {"pipeline_only", "sample"}:
            labels[c["case_id"]] = "pipeline_only"
            continue
        if run and run.get("kind") == "robustness":
            labels[c["case_id"]] = "robustness"
            continue
        if run and rejected[run["run_id"]] == "invalid_run":
            labels[c["case_id"]] = "invalid_run"
            continue
        b = bucket(str(c["rule_id"]))
        if ((run and rejected[run["run_id"]]) or (c.get("origin") or {}).get("run_id_conflict")
                or lineage(c)["state"] == "conflict"):
            label = "unlabelled"
            b[label] += 1
        elif run is None:
            label = "fp_human" if _human_fp(c) else "unlabelled"
            b["human_fp" if label == "fp_human" else "unlabelled"] += 1
        elif exp is not None:
            matched.add((run["run_id"], str(exp["rule_id"])))
            if exp.get("case", True) is False:  # shadow rule opened a case: a lifecycle bug, whatever the ground truth
                label = "shadow_violation"
            else:
                label = "tp" if run.get("malicious") else "fp"
            b[label] += 1
        elif run.get("malicious"):
            label = "unplanned"  # fired during an attack but the scenario did not predict it: review the expectation
            b["unplanned"] += 1
        else:
            label = "fp"         # anything a benign run produces that it did not list is a false positive
            b["fp"] += 1
        labels[c["case_id"]] = label
    for run in runs:
        if rejected[run["run_id"]] and not run.get("canary"):
            continue
        for e in run.get("expect", []):
            if str(e["rule_id"]) in canary_rules:
                canary["expected"] += e.get("case", True) is True
                continue
            if rejected[run["run_id"]] or (run["run_id"], str(e["rule_id"])) in matched or e.get("optional"):
                continue
            b = bucket(str(e["rule_id"]))
            if e.get("case", True) and run.get("malicious") is True and any(
                    str(c["rule_id"]) == str(e["rule_id"]) and c["source"] == e["source"] and merged_in_run(c, run)
                    for c in cases if not c.get("sample") and lineage(c)["state"] != "conflict"
                    and not (c.get("origin") or {}).get("run_id_conflict")
                    and not any(((a.get("detail") or {}).get("origin") or {}).get("run_id_conflict")
                                for a in c.get("audit") or [] if a.get("action") == "alert_deduplicated")):
                b["tp"] += 1          # detected; dedup merged it into the case already open on this target
                b["tp_merged"] += 1
                continue
            observed = (run.get("observed") or {}).get(f"{e['source']}:{e['rule_id']}")
            if e.get("case", True):
                if run.get("malicious") is True:
                    b["fn"] += 1
                    # guardduty expectations have no SIEM layer: their miss is a detection miss by definition
                    key = {True: "fn_pipeline", False: "fn_detection"}.get(
                        observed, "fn_detection" if e["source"] == "guardduty" else "fn_unverified")
                    b[key] += 1
            else:  # shadow rule: no case is expected, but only a rule that really fired proves the lifecycle works
                # Not a case-layer TP or FN either way: no case was due. Counting shadow_missed as FN while shadow_ok is
                # never a TP showed recall 0.0 for rules that fired in most runs (report 2026-10-30, 100100/100102).
                # The miss is a detection-layer FN, scored in detection_quality.
                if observed is True:
                    b["shadow_ok"] += 1
                elif observed is False:
                    b["shadow_missed"] += 1  # the rule never alerted, not even in shadow
                else:
                    b["shadow_unverified"] += 1  # nobody checked the SIEM: cannot call this a pass
    for b in rules.values():
        fp = b["fp"] + b["human_fp"] + b["shadow_violation"]
        b["precision"] = round(b["tp"] / (b["tp"] + fp), 3) if b["tp"] + fp else None
        b["recall"] = round(b["tp"] / (b["tp"] + b["fn"]), 3) if b["tp"] + b["fn"] else None
        _with_intervals(b, ("fp", "human_fp", "shadow_violation"))
    canary["pipeline_ok"] = (canary["observed"] >= canary["expected"]) if canary["expected"] else None
    return {"rules": rules, "labels": labels, "canary": canary,
            "invalid_runs": sorted(k for k, v in rejected.items() if v == "invalid_run")}


def detection_quality(runs: list[dict], rules_meta: dict | None = None, releases=release_metadata) -> dict:
    """SIEM-layer TP/FP/FN per rule from `run.siem_alerts`, independent of lifecycle state and of the case pipeline.

    Runs that were not observed (no `siem_alerts`), failed, or are pipeline-only are not scored but counted.
    Precision needs false-positive opportunities: `benign_runs` per rule counts the observed benign runs during which
    the rule was deployed. With none, precision is not measured (None), not 1.0 (lab 2026-10-20: rules deployed an
    hour earlier showed precision 1.0 with no benign run behind it).
    """
    rules_meta = rules_meta or {}
    states = {str(m.get("wazuh_rule_id") or m.get("rule_id")): m.get("state") for m in rules_meta.values()}
    keys = {str(m.get("wazuh_rule_id") or m.get("rule_id")): (k, m) for k, m in rules_meta.items()}
    rules: dict[str, dict] = {}
    unobserved = 0

    def bucket(rule_id: str) -> dict:
        return rules.setdefault(rule_id, {"state": states.get(rule_id), "tp": 0, "fp": 0, "fn": 0, "unplanned": 0,
                                          "benign_runs": 0})

    benign_runs = 0
    cohorts = {}
    # alerts a benign run declares as its correct outcome (not false_positive): an exception rule taking the benign
    # activity (100112 service account, 100146 package manager). Neither TP nor FP, but the evidence that it works.
    benign_expected: dict[str, int] = {}
    for run in runs:
        if exclusion(run):
            continue
        if not isinstance(run.get("siem_alerts"), list):
            unobserved += 1
            continue
        alerted = {str(a["rule_id"]) for a in run["siem_alerts"]}
        listed = {str(e["rule_id"]) for e in run.get("expect", [])
                  if e["source"] in ("wazuh", "suricata") and not e.get("false_positive")}
        required = {str(e["rule_id"]) for e in run.get("expect", [])
                    if e["source"] in ("wazuh", "suricata") and not e.get("optional")}
        if run.get("malicious"):
            for r in required:
                bucket(r)["tp" if r in alerted else "fn"] += 1
            for r in alerted - listed:
                bucket(r)["unplanned"] += 1
        else:
            benign_runs += 1
            cohort = (run.get("scenario") or "?", run.get("rules_release") or "")
            group = cohorts.setdefault(cohort, {"scenario": cohort[0], "release": cohort[1], "runs": 0,
                                                "false_positives": {}, "expected": {}})
            group["runs"] += 1
            for rid in alerted:
                column = group["expected" if rid in listed else "false_positives"]
                column[rid] = column.get(rid, 0) + 1
            for r in alerted - listed:
                bucket(r)["fp"] += 1
            for r in alerted & listed:
                benign_expected[r] = benign_expected.get(r, 0) + 1
            for rid, (key, meta) in keys.items():
                if rid in alerted or rule_was_deployed(key, meta, run, releases):
                    bucket(rid)["benign_runs"] += 1
    for b in rules.values():
        measured = b["benign_runs"] > 0 and b["tp"] + b["fp"] > 0
        b["precision"] = round(b["tp"] / (b["tp"] + b["fp"]), 3) if measured else None
        b["recall"] = round(b["tp"] / (b["tp"] + b["fn"]), 3) if b["tp"] + b["fn"] else None
        _with_intervals(b)
        if not measured:
            b["precision_ci95"] = None
    return {"rules": {r: b for r, b in rules.items() if b["tp"] + b["fp"] + b["fn"] + b["unplanned"]},
            "benign_runs": benign_runs, "unobserved_runs": unobserved,
            "benign_expected": dict(sorted(benign_expected.items())),
            "benign_cohorts": [cohorts[k] for k in sorted(cohorts)]}


def credits_technique(case: dict, runs: list[dict], labels: dict) -> bool:
    """A TP case counts as detecting its run's technique only when the run expected that rule as its detection, not as
    an `optional` side effect (host-reactivate-account: the account its set-up creates also fires 100110)."""
    if labels.get(case["case_id"]) != "tp":
        return False
    run, exp = attribute(case, runs)
    return bool(run and not exclusion(run)) and not case.get("sample") and exp is not None and not exp.get("optional")


def variant_coverage(runs: list[dict], cases: list[dict], labels: dict, scenarios: dict, art_index: dict) -> dict:
    """Per technique: the public Atomic Red Team tests the pinned Linux index lists, how many distinct tests the lab
    ran (valid malicious runs), and how many of those were detected (an expected rule alerted, or a TP case). It shows
    how much of the public procedure space behind each claim was tried; a test run in observation (no rule expected
    yet) counts as run, not detected. The index includes tests whose name says FreeBSD; they are counted, not hidden."""
    guid_of = {sid: (s.get("atomic") or {}).get("test_guid") for sid, s in scenarios.items()}
    tests = (art_index or {}).get("tests", {})
    per: dict[str, dict] = {}
    detected_cases = {c["case_id"] for c in cases if credits_technique(c, runs, labels)}
    for r in runs:
        guid = guid_of.get(r.get("scenario"))
        if not guid or guid not in tests or r.get("malicious") is not True or exclusion(r):
            continue
        tp_case = any(case_in_run(c, r) for c in cases if c["case_id"] in detected_cases)
        if "siem_alerts" not in r and not tp_case:
            continue  # never observed (e.g. the runner stopped during the wait): neither detected nor missed
        tech = tests[guid]["technique"]
        row = per.setdefault(tech, {"in_index": sum(1 for t in tests.values() if t["technique"] == tech),
                                    "run": set(), "detected": set()})
        row["run"].add(guid)
        required = {str(e["rule_id"]) for e in r.get("expect", []) if not e.get("optional")}
        alerted = {str(a["rule_id"]) for a in r.get("siem_alerts", [])}
        if (required & alerted) or tp_case:
            row["detected"].add(guid)
    out = {t: {"in_index": v["in_index"], "run": len(v["run"]), "detected": len(v["detected"])}
           for t, v in sorted(per.items())}
    techniques_in_index = len({t["technique"] for t in tests.values()})
    return {"techniques": out, "index_tests": len(tests), "index_techniques": techniques_in_index,
            "index_ref": (art_index or {}).get("ref")}


def attack_coverage(rules_meta: dict, runs: list[dict], labels: dict, cases: list[dict]) -> dict:
    """Techniques exercised by valid malicious runs and whether the system detected them (a TP case, or the expected
    rule alerting in the SIEM). Techniques of lab procedures (`ssm_shell`) are reported apart: their technique was
    declared by us, not taken from a public source."""
    live = {t for m in rules_meta.values() if m.get("state") in ("active", "enforce") for t in m.get("mitre", [])}
    valid = [r for r in runs if r.get("malicious") is True and not exclusion(r)]
    exercised = {t for r in valid if r.get("evidence", r.get("kind") != "ssm_shell") for t in r.get("techniques", [])}
    declared = {t for r in valid if not r.get("evidence", r.get("kind") != "ssm_shell")
                for t in r.get("techniques", [])} - exercised
    detected = set()
    for c in cases:
        if credits_technique(c, runs, labels):
            run, _ = attribute(c, runs)
            detected |= set((run or {}).get("techniques", []))
    for r in valid:
        required = {str(e["rule_id"]) for e in r.get("expect", []) if not e.get("optional")}
        if required & {str(a["rule_id"]) for a in r.get("siem_alerts", [])}:
            detected |= set(r.get("techniques", []))
    return {"techniques_in_active_rules": sorted(live), "techniques_exercised": sorted(exercised),
            "techniques_declared_by_lab_procedures": sorted(declared),
            "techniques_detected": sorted(detected & exercised),
            "coverage_of_exercised": round(len(detected & exercised) / len(exercised), 3) if exercised else None}


def baseline_comparison(baseline: list[dict], soar_activity_to_contained: dict[str, dict],
                        soar_steps: dict[str, list[int]] | None = None) -> dict:
    """Manual response vs SOAR, on the same interval: from the activity the detector saw (baseline: the occurrence of
    the GuardDuty finding; SOAR: the case's activity_time, the same clock as schema.normalize_guardduty) to containment.
    Both include the detector's own delay and the human reaction time (noticing + deciding); the SOAR number is NOT the
    approval-to-containment time, which would compare an automated step with a whole manual response, nor the
    case-to-containment time, whose clock starts after the detector's delay.

    Like with like: both sides are grouped by response plan (`plan` of a drill row, `response_plan.type` of a case).
    Disabling a key in the IAM console and isolating an instance are different responses, so a plan is compared only
    when both sides measured it; a side without data is reported as such, never filled in."""
    base: dict[str, dict[str, list[float]]] = {}
    for r in baseline:
        if r.get("seconds_to_contain") in (None, ""):
            continue
        row = base.setdefault(r.get("plan") or UNKNOWN_PLAN, {"secs": [], "steps": []})
        row["secs"].append(_nonnegative_float(r["seconds_to_contain"], "seconds_to_contain"))
        if r.get("manual_steps") not in (None, ""):
            row["steps"].append(_nonnegative_float(r["manual_steps"], "manual_steps"))
    if not base:
        return {"available": False, "drills": 0,
                "note": "no manual containment measured yet: needs console drills (docs/evaluation.md, Baseline)"}
    by_plan = {}
    for plan in sorted(set(base) | {p for p, s in soar_activity_to_contained.items() if s.get("n")}):
        b = base.get(plan, {"secs": [], "steps": []})
        soar, steps = soar_activity_to_contained.get(plan) or {}, (soar_steps or {}).get(plan) or []
        base_p50, soar_p50 = percentile(b["secs"], 50), soar.get("p50")
        # `unknown` on both sides would pair two unrelated populations
        comparable = plan != UNKNOWN_PLAN and base_p50 is not None and soar_p50 is not None
        by_plan[plan] = {"drills": len(b["secs"]), "baseline_contain_p50_s": base_p50,
                         "soar_cases": soar.get("n", 0), "soar_activity_to_contained_p50_s": soar_p50,
                         "baseline_manual_steps_mean": round(statistics.fmean(b["steps"]), 1) if b["steps"] else None,
                         "soar_manual_steps": round(statistics.fmean(steps), 1) if steps else None,
                         "comparable": comparable,
                         "contain_time_delta_s": round(base_p50 - soar_p50, 2) if comparable else None}
    return {"available": True, "drills": sum(len(b["secs"]) for b in base.values()), "by_plan": by_plan,
            "note": "both from the activity the detector saw to containment, detector delay and human reaction "
                    "included; compared per response plan"}


def window_headroom(cases: list[dict], runs: list[dict]) -> dict:
    """Per scenario: the latest detection after a run ended (SIEM alert or attributed case) vs its settle window.

    The settle windows are an operator choice; this checks them against what was measured. A window is `tight` when
    the slowest observed detection used more than half of it: a slower one next time could fall outside and become a
    false negative. Runs with a run-specific target have no cut-off (catalog.case_in_run), their lag is informative.
    """
    out: dict[str, dict] = {}
    for r in runs:
        end = parse_iso(r.get("ended_at"))
        if end is None or execution_failed(r) or r.get("kind") == "robustness":
            continue
        times = [parse_iso(a.get("timestamp")) for a in r.get("siem_alerts") or []]
        times += [parse_iso(c.get("created_at")) for c in cases if case_in_run(c, r)]
        lags = [(t - end).total_seconds() for t in times if t is not None]
        row = out.setdefault(r.get("scenario", "?"), {"runs": 0, "max_lag_s": None,
                                                      "settle_s": int(r.get("settle_seconds", 120)),
                                                      "cut_off": not r.get("target_unique")})
        row["runs"] += 1
        if lags:
            row["max_lag_s"] = round(max([max(lags)] + ([row["max_lag_s"]] if row["max_lag_s"] is not None else [])), 1)
    for row in out.values():
        row["tight"] = bool(row["cut_off"] and row["max_lag_s"] is not None and row["max_lag_s"] > row["settle_s"] / 2)
    return out


def in_scope(cases: list[dict], runs: list[dict], since: str | None) -> tuple[list[dict], list[dict]]:
    """Cases created and runs started at or after `since` (ISO time). A system change (e.g. a detection fix) starts a
    new measurement period: mixing runs of two versions would blame the fixed system for the old one's misses."""
    if not since:
        return cases, runs
    start = parse_iso(since)
    if start is None:
        raise ValueError(f"--since must be an ISO timestamp, got {since!r}")
    keep_c = [c for c in cases if (t := parse_iso(c.get("created_at"))) and t >= start]
    keep_r = [r for r in runs if (t := parse_iso(r.get("started_at"))) and t >= start]
    return keep_c, keep_r


def deployments_in_scope(deployments: list[dict], since: str | None) -> list[dict]:
    """Rule releases deployed at or after `since`, the same measurement period as the cases and runs."""
    if not since:
        return deployments
    start = parse_iso(since)
    if start is None:
        raise ValueError(f"--since must be an ISO timestamp, got {since!r}")
    return [d for d in deployments if (t := parse_iso(d.get("deployed_at"))) and t >= start]


def deployment_outcome(d: dict) -> str:
    """tools/release.py writes deployment.json for every publish: also when the lab was off (every target
    `skipped_lab_off`, or no target with --no-deploy) and when a host rejected the release (`failed`). Only `deployed`
    (at least one target really took it) measures commit -> active on the lab; one with another target failed is
    counted there too and reported apart (rule_releases.partial_failure)."""
    statuses = {t.get("status") for t in d.get("targets") or []}
    if "deployed" in statuses:
        return "deployed"
    return "failed" if "failed" in statuses else "lab_off"


def activity_time(case: dict) -> datetime | None:
    """When the activity behind this case happened. GuardDuty: the one that triggered this delivery (eventLastSeen,
    kept in `extra.last_seen`); cases stored before the schema used it carry the first occurrence as event_time, hours
    early for a recurring finding."""
    last = parse_iso((case.get("extra") or {}).get("last_seen")) if case["source"] == "guardduty" else None
    return last or parse_iso(case.get("event_time"))


def plan_of(case: dict) -> str:
    return (case.get("response_plan") or {}).get("type") or UNKNOWN_PLAN


def attribution(case: dict, runs: list[dict]) -> dict:
    """Origin of the opening alert, separate from a response verdict or a simulated operator."""
    run, exp = attribute(case, runs)
    actor = SIM_ACTOR_RE.match(str(case.get("approver") or ""))
    linked = False
    if case.get("sample"):
        kind, basis = "sample", "provider_sample"
        linked = bool(case.get("run_id") and run and exp and run.get("kind") == "guardduty_sample"
                      and not execution_failed(run) and not run.get("observation_error"))
    elif (case.get("origin") or {}).get("run_id_conflict") or lineage(case)["state"] == "conflict":
        kind, basis = "unknown", "evidence_conflict"
    elif actor and case.get("run_id") and actor.group(1) != case["run_id"]:
        kind, basis = "unknown", "conflict"
    elif not run:
        candidates = any(case_in_run(case, r) for r in runs)
        kind, basis = "unknown", "ambiguous" if candidates else "no_link"
    elif execution_failed(run) or run.get("observation_error"):
        kind, basis = "unknown", "invalid_run"
    elif case.get("run_id"):
        targets = {case.get("resource_id"), (case.get("resource") or {}).get("agent_name")} - {None, ""}
        if not exp:
            kind, basis = "unknown", "unexpected_rule"
        elif targets and run.get("target") and run["target"] not in targets:
            kind, basis = "unknown", "target_conflict"
        else:
            kind, basis, linked = "simulation", "event_id", True
    elif actor:
        kind, basis = "unknown", "runner_action"
    elif not run.get("target"):
        kind, basis = "unknown", "time_only"
    elif not exp:
        kind, basis = "unknown", "unexpected_rule"
    else:
        kind, basis = "unknown", "unique_target" if run.get("target_unique") else "target_window"

    verdict = "unverified"
    if kind == "simulation" and not exclusion(run):
        verdict = "test" if run["malicious"] else "benign_test"
    elif kind == "sample":
        verdict = "test"
    elif (basis == "no_link" and not actor and not case.get("run_id") and not dry_run(case)
          and not case.get("decided_by_assistant") and str(case.get("approver", "")).startswith(("cli:", "slack:"))
          and case.get("status") in {"DISMISSED", "RESTORED"}):
        # Dismissing a case alone is not an explicit confirmation of benign activity.
        verdict = {"true_positive": "threat", "false_positive": "false_alarm",
                   "benign": "benign"}.get(case.get("verdict"), "unverified")
    return {"kind": kind, "basis": basis, "verdict": verdict,
            "scenario": run.get("scenario") if linked else None, "run_id": run["run_id"] if linked else None,
            "runner_decision": bool(actor)}


def case_review(case: dict, label: str | None, runs: list[dict]) -> dict:
    """Titles may contain identifiers. Omit raw payloads and response parameters."""
    origin = case.get("origin") or {}
    return {"case_id": case["case_id"], "source": case["source"], "rule_id": case["rule_id"],
            "title": case.get("title") if isinstance(case.get("title"), str) else None,
            "source_check": case.get("source_check") or {}, "event_time": case.get("event_time"),
            "severity_native": case.get("severity_native"), "severity_id": case.get("severity_id"),
            "trace": trace(case, dry_run(case)), "attribution": attribution(case, runs),
            "status": case["status"], "label": label, "severity": case.get("severity"),
            "requested": origin.get("requested_plan"), "effective": plan_of(case),
            "evidence_digest": bool((origin.get("evidence") or {}).get("sha256")),
            "dry_run": dry_run(case), "notified": bool(case.get("notified_at"))}


def _response_rates(scored, total):
    """Error rates conditional on a scored proposal, not attack prevalence or executed actions."""
    def rate(n, d):
        return {"count": n, "total": d, "rate": round(n / d, 4) if d else None}

    review = [r for r in scored if r["expected_plan"] == "none"]
    required = [r for r in scored if r["expected_plan"] != "none"]
    return {
        "unscored": rate(total - len(scored), total),
        "unnecessary_containment": rate(sum(r["proposed_plan"] != "none" for r in review), len(review)),
        "missed_containment": rate(sum(r["proposed_plan"] == "none" for r in required), len(required)),
        "wrong_action_or_target": rate(sum(not r["correct"] and r["proposed_plan"] != "none"
                                           for r in required), len(required)),
    }


def decision_quality(cases: list[dict], runs: list[dict], labels: dict) -> dict:
    """One proposal per notified case. Expectations must have been recorded before the run."""
    rows = []
    excluded = Counter()
    for case in cases:
        cid = case["case_id"]
        label = labels.get(cid) or "unlabelled"
        if label not in {"tp", "fp"}:
            excluded[label] += 1
            continue
        if dry_run(case) or not case.get("notified_at"):
            excluded["dry_run" if dry_run(case) else "not_notified"] += 1
            continue
        run, exp = attribute(case, runs)
        link = attribution(case, runs)
        if not run or link["kind"] != "simulation":
            excluded[link["basis"]] += 1
            continue
        if exclusion(run) in {"pipeline_only", "sample", "robustness", "invalid_run"}:
            excluded[exclusion(run)] += 1
            continue
        expected = (exp or {}).get("expected_plan")
        actual = plan_of(case)
        params = (case.get("response_plan") or {}).get("params") or {}
        target = None
        if actual == "ec2_isolate":
            target = params.get("instance_id")
        elif actual == "iam_key_disable" and params.get("user_name") and params.get("access_key_id"):
            target = f"{params['user_name']}/{params['access_key_id']}"
        target_ok = target == run["target"] if target and run.get("target") else None
        correct = None
        snapshot = expectation_state(run)
        if snapshot != "predeclared":
            reason, target_ok = snapshot, None
        elif expected is None:
            reason = "missing_expectation"
        elif expected not in {"none", "ec2_isolate", "iam_key_disable"}:
            reason, target_ok = "unsupported_expectation", None
        elif actual not in ("none", "ec2_isolate", "iam_key_disable"):
            reason = "missing_proposal"
        else:
            if expected != actual:
                correct, reason = False, "plan_mismatch"
            elif expected == "none":
                correct, reason = True, "review_only"
            else:
                correct = target_ok
                reason = {None: "missing_target", True: "match", False: "target_mismatch"}[target_ok]
        created, notified = parse_iso(case.get("created_at")), parse_iso(case.get("notified_at"))
        delay = (notified - created).total_seconds() if created and notified and notified >= created else None
        rows.append({"case_id": cid, "run_id": run["run_id"], "expected_plan": expected,
                     "case_to_notification_s": delay,
                     "snapshot": snapshot, "recorded_at": (run.get("predeclared") or {}).get("recorded_at")
                     if isinstance(run.get("predeclared"), dict) else None, "proposed_plan": actual,
                     "target_matches": target_ok, "correct": correct, "reason": reason})
    scored = [row for row in rows if row["correct"] is not None]
    matches = sum(row["correct"] for row in scored)
    comparable = [r for r in rows if r["snapshot"] == "predeclared" and r["reason"] != "unsupported_expectation"
                  and r["expected_plan"] is not None and r["reason"] != "missing_proposal"]
    return {"cases": rows, "scored": len(scored), "correct": matches,
            "input_cases": len(cases), "excluded": dict(sorted(excluded.items())),
            "rates": _response_rates(scored, len(rows)),
            "case_to_notification_s": summary([r["case_to_notification_s"] for r in rows]),
            "plans_checked": len(comparable),
            "plans_matching": sum(r["expected_plan"] == r["proposed_plan"] for r in comparable),
            "wrong_targets": sum(r["reason"] == "target_mismatch" for r in rows),
            "missing_expectation": sum(row["expected_plan"] is None for row in rows),
            "accuracy_ci95": clopper_pearson(matches, len(scored)),
            "accuracy": round(matches / len(scored), 3) if scored else None,
            "target_checked": sum(row["target_matches"] is not None for row in rows),
            "target_matches": sum(row["target_matches"] is True for row in rows)}


def dry_run(case: dict) -> bool:
    """True when the case's response ran in dry-run: nothing changed in AWS, yet verify reports the containment as
    done (contain._verify accepts dry). Read from `dry_run` on the case when it has one; otherwise from its audit
    details (preflight_ok, status:ISOLATED, status:RESTORED), in `case["audit"]` as tools/export_evidence writes it and
    main() loads it."""
    if case.get("dry_run") is not None:
        return bool(case["dry_run"])
    return any((a.get("detail") or {}).get("dry_run") is True for a in case.get("audit") or [])


RESPONSE_TIMES = ("containment_seconds", "evidence_seconds", "restore_seconds", "isolated_at")


def harness_outcome(run: dict, cases: list[dict]) -> dict | None:
    """For a robustness run whose harness raised: the case the run decided (actor `sim:<run_id>`), if any. With one,
    the system did execute (e.g. robust-mid-failure 2026-10-18, run 851a: the case reached FAILED with the host left
    contained, then the harness's own recovery step failed), which is not the same as a run that never started."""
    case = next((c for c in cases if str(c.get("approver") or "") == f"sim:{run['run_id']}"), None)
    if case is None:
        return None
    return {"case_id": case["case_id"], "status": case.get("status"), "safe_state": case.get("safe_state")}


def failed_cases(cases: list[dict], runs: list[dict]) -> list[dict]:
    """Every case that ended FAILED, with its cause, so a count in the report is never read without one: a fault the
    robustness harness injected on purpose (approver sim:<robustness run>, InjectedFault) is not an operational
    failure. The resource is not listed (an IAM resource id holds the access key id)."""
    kinds = {r["run_id"]: r.get("kind") for r in runs}
    out = []
    for c in sorted((c for c in cases if c.get("status") == "FAILED"), key=lambda c: c["case_id"]):
        actor = str(c.get("approver") or "")
        run_id = actor[4:] if actor.startswith("sim:") else None
        injected = c.get("failure_error") == "InjectedFault"
        origin = ("robustness" if kinds.get(run_id) == "robustness" or injected else
                  "simulation" if run_id else "operational")
        out.append({"case_id": c["case_id"], "source": c.get("source"), "rule_id": c.get("rule_id"),
                    "error": c.get("failure_error"), "origin": origin, "run": run_id,
                    "safe_state": c.get("safe_state"), "manual_recovery_at": c.get("manual_recovery_at")})
    return out


def compute_metrics(cases: list[dict], runs: list[dict], rules_meta: dict | None = None,
                    baseline: list[dict] | None = None, deployments: list[dict] | None = None,
                    cost: dict | None = None, scenarios: dict | None = None, art_index: dict | None = None) -> dict:
    rules_meta = rules_meta or {}
    cls = classify(cases, runs, canary_ids(rules_meta))
    excluded = {"pipeline_only", "sample", "invalid_run"}
    measured_cases = [c for c in cases if cls["labels"].get(c["case_id"]) not in excluded]
    pipeline: dict[str, list[float]] = {}
    e2e: dict[str, list[float]] = {}
    for c in measured_cases:
        ev, cr = activity_time(c), parse_iso(c.get("created_at"))
        if ev and cr:
            pipeline.setdefault(c["source"], []).append(max(0.0, (cr - ev).total_seconds()))
        run, exp = attribute(c, runs)
        if run and exp and cr and not exclusion(run):
            e2e.setdefault(c["source"], []).append(max(0.0, (cr - parse_iso(run["started_at"])).total_seconds()))
    total_alerts = sum(int(c.get("alert_count", 1)) for c in measured_cases)
    # response times are measured on real responses only: a dry run changes nothing in AWS but verify passes it
    dry = [c for c in cases if dry_run(c) and any(c.get(k) is not None for k in RESPONSE_TIMES)]
    live = [c for c in cases if not dry_run(c) and cls["labels"].get(c["case_id"]) not in {"sample", "pipeline_only"}]
    plans = sorted({plan_of(c) for c in live if c.get("containment_seconds") is not None or c.get("isolated_at")})
    containment = summary([c["containment_seconds"] for c in live if c.get("containment_seconds") is not None])
    # `decided_by_assistant`: set by hand in DynamoDB on the case an AI assistant approved through the CLI before the
    # CLI required a human approver (commit 25af333). Its approval wait is not a human's, so it is left out (and named
    # in the report) wherever the approval is part of the interval.
    by_assistant = [c for c in live if c.get("isolated_at") and c.get("decided_by_assistant")]
    contained = [c for c in live if c.get("isolated_at") and not c.get("decided_by_assistant")]

    def to_contained(group: list[dict], start=lambda c: parse_iso(c.get("created_at"))) -> dict:
        return summary([round((parse_iso(c["isolated_at"]) - start(c)).total_seconds(), 2) for c in group if start(c)])
    case_to_contained = to_contained(contained)
    case_to_contained_by_plan = {p: to_contained([c for c in contained if plan_of(c) == p]) for p in plans}
    approval_wait = summary([round((parse_iso(c["approved_at"]) - parse_iso(c["notified_at"])).total_seconds(), 2)
                             for c in contained if parse_iso(c.get("approved_at")) and parse_iso(c.get("notified_at"))])
    robustness = [r for r in runs if r.get("kind") == "robustness"]
    outcomes = {r["run_id"]: harness_outcome(r, cases) for r in robustness if execution_failed(r)}
    deployments = deployments or []
    released = {k: sum(1 for d in deployments if deployment_outcome(d) == k) for k in ("deployed", "lab_off", "failed")}
    released["partial_failure"] = sum(1 for d in deployments if deployment_outcome(d) == "deployed"
                                      and any(t.get("status") == "failed" for t in d.get("targets") or []))
    lead = []
    for d in deployments:
        a, b = parse_iso(d.get("commit_time")), parse_iso(d.get("deployed_at"))
        if a and b and deployment_outcome(d) == "deployed":
            lead.append((b - a).total_seconds())
    eligibility = Counter(exclusion(r) or "eligible" for r in runs)
    reviews = [case_review(c, cls["labels"].get(c["case_id"]), runs) for c in cases]
    return {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": {"rules_releases": sorted({r["rules_release"] for r in runs if r.get("rules_release")}),
                  "first_run": min((r["started_at"] for r in runs if r.get("started_at")), default=None)},
        "counts": {"cases": len(cases), "measured_cases": len(measured_cases),
                   "excluded_cases": len(cases) - len(measured_cases),
                   "excluded_by_reason": {k: sum(1 for c in cases if cls["labels"].get(c["case_id"]) == k)
                                          for k in sorted(excluded)
                                          if any(cls["labels"].get(c["case_id"]) == k for c in cases)},
                   "invalid_runs": cls["invalid_runs"], "alerts": total_alerts, "runs": len(runs),
                   "by_status": {s: sum(1 for c in cases if c["status"] == s) for s in sorted({c["status"] for c in cases})}},
        "detection_latency_by_source_s": {"alert_to_case": {k: summary(v) for k, v in pipeline.items()},
                                          "run_start_to_case": {k: summary(v) for k, v in e2e.items()}},
        "response_exclusions": {"dry_run": sorted(c["case_id"] for c in dry),
                                "decided_by_assistant": sorted(c["case_id"] for c in by_assistant)},
        "time_to_containment_s": containment,
        "time_to_containment_by_plan_s": {p: summary([c["containment_seconds"] for c in live if plan_of(c) == p
                                                      and c.get("containment_seconds") is not None]) for p in plans},
        "approval_wait_s": approval_wait,
        "case_to_containment_s": case_to_contained,
        "case_to_containment_by_plan_s": case_to_contained_by_plan,
        "time_to_evidence_preservation_s": summary([c["evidence_seconds"] for c in live
                                                    if c.get("evidence_seconds") is not None]),
        "time_to_restore_s": summary([c["restore_seconds"] for c in live if c.get("restore_seconds") is not None]),
        "trial_eligibility": dict(sorted(eligibility.items())),
        "rule_quality": cls["rules"],
        "case_review": reviews,
        "origins": {k: sum(r["attribution"]["kind"] == k for r in reviews)
                    for k in ("sample", "simulation", "unknown")},
        "decision_quality": decision_quality(cases, runs, cls["labels"]),
        "detection_quality": detection_quality(runs, rules_meta),
        "pipeline_canary": cls["canary"],
        "attack_coverage": attack_coverage(rules_meta, runs, cls["labels"], cases),
        "variant_coverage": variant_coverage(runs, cases, cls["labels"], scenarios or {}, art_index or {}),
        # same population on both sides: excluded cases (samples, failed runs) have their alerts excluded too
        "alert_duplication_reduction": {
            "alerts": total_alerts, "cases": len(measured_cases),
            "reduction": round(1 - len(measured_cases) / total_alerts, 3) if total_alerts else None},
        "rule_deployment_lead_time_s": summary(lead),
        "rule_releases": released,
        "window_headroom": window_headroom(cases, runs),
        "failed_cases": failed_cases(cases, runs),
        # a run whose harness raised is not scored. It either tested nothing (its own setup error), or the system did
        # run and only the harness failed afterwards: `system_outcome` (the case it decided) tells the two apart.
        "robustness": {"runs": sum(1 for r in robustness if not execution_failed(r)),
                       "passed": sum(1 for r in robustness if r.get("result", {}).get("pass")),
                       "not_executed": sum(1 for o in outcomes.values() if o is None),
                       "harness_failed": sum(1 for o in outcomes.values() if o is not None),
                       "detail": [{"run": r["run_id"], "scenario": r["scenario"], "pass": r.get("result", {}).get("pass"),
                                   "executed": not execution_failed(r), "system_outcome": outcomes.get(r["run_id"]),
                                   "checks": r.get("result", {}).get("checks", [])} for r in robustness]},
        "operating_cost": cost or {"available": False, "note": "no cost data: run without --offline so that "
                                   "CloudTrail, the Pricing API and Cost Explorer can be queried"},
        "baseline_comparison": baseline_comparison(
            baseline or [], {p: to_contained([c for c in contained if plan_of(c) == p], activity_time) for p in plans},
            {p: [manual_steps(c) for c in contained if plan_of(c) == p] for p in plans}),
    }


def _nonnegative_float(value, field: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as err:
        raise ValueError(f"{field} must be numeric") from err
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{field} must be finite and non-negative")
    return number



def _guarded(fn, *args) -> dict:
    """Each AWS-backed source may be unavailable (no credentials, tag not activated yet): say so, never fill it in."""
    try:
        return fn(*args)
    except Exception as err:  # noqa: BLE001
        return {"error": f"{type(err).__name__}: {err}"}


def collect_cost(days: int) -> dict:
    """Lab sessions from CloudTrail, billed cost from Cost Explorer, list-price estimate from the Pricing API."""
    import boto3
    from siemsoar import aws

    from evaluation.monitoring import sources
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    sessions = sources.sessions_from_cloudtrail(aws.client("cloudtrail"), start, end)
    types = sorted({t for s in sessions for t in s["types"]})

    def estimate() -> dict:
        pricing = boto3.client("pricing", region_name="us-east-1")  # the Pricing API only exists there
        prices = {t: sources.ec2_hourly_price(pricing, t, aws.region()) for t in types}
        return sources.estimate_session_cost(sessions, prices)

    ce = boto3.client("ce", region_name="us-east-1")
    return {"sessions": [{**s, "start": s["start"].isoformat(), "end": s["end"].isoformat()} for s in sessions],
            "actual": _guarded(sources.actual_cost, ce, start, end), "estimate": _guarded(estimate)}


def load_deployments(prefix: str) -> list[dict]:
    """releases/<sha>/deployment.json written by the rules workflow (commit_time, deployed_at)."""
    from siemsoar import aws
    account = aws.client("sts").get_caller_identity()["Account"]
    bucket, out = f"{prefix}-rules-{account}", []
    pages = aws.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="releases/")
    for page in pages:
        for o in page.get("Contents", []):
            if o["Key"].endswith("/deployment.json"):
                out.append(json.loads(aws.client("s3").get_object(Bucket=bucket, Key=o["Key"])["Body"].read()))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", default="siemsoar")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--days", type=int, default=30, help="how far back CloudTrail/Cost Explorer are queried (max 90)")
    ap.add_argument("--offline", nargs=2, metavar=("CASES_JSON", "RUNS_JSON"))
    ap.add_argument("--since", help="only cases/runs from this ISO time on (start of a measurement period)")
    args = ap.parse_args(argv)

    from tools import rulesctl
    deployments: list[dict] = []
    cost: dict | None = None
    baseline: list[dict] = []
    if args.offline:
        cases, runs = (json.loads(Path(p).read_text(encoding="utf-8")) for p in args.offline)
    else:
        from siemsoar import aws

        from evaluation.monitoring import sources
        cases, runs = live_history(args.prefix)
        try:
            deployments = load_deployments(args.prefix)
        except Exception as err:  # noqa: BLE001
            print(f"warning: could not read deployments: {err}", file=sys.stderr)
        try:
            cost = collect_cost(args.days)
        except Exception as err:  # noqa: BLE001
            cost = {"available": False, "note": f"AWS cost sources unavailable: {type(err).__name__}: {err}"}
        end = datetime.now(UTC)  # the baseline is measured from CloudTrail, never typed in
        measured = _guarded(lambda: {"rows": sources.baseline_from_cloudtrail(
            aws.client("cloudtrail"), aws.client("guardduty"), end - timedelta(days=args.days), end)})
        if "error" in measured:
            print(f"warning: baseline from CloudTrail unavailable: {measured['error']}", file=sys.stderr)
        baseline = measured.get("rows", [])
    cases, runs = in_scope(cases, runs, args.since)
    if not args.offline and os.environ.get("EVIDENCE_BUCKET"):
        from evaluation.evidence.source_check import reader
        reader(aws.fast_client("s3"), os.environ["EVIDENCE_BUCKET"])(cases)
    deployments = deployments_in_scope(deployments, args.since)
    from simulation import catalog
    from tools import refdata
    m = compute_metrics(cases, runs, rulesctl.load_metadata(), baseline, deployments, cost,
                        catalog.load_scenarios(catalog.SCENARIO_DIR), refdata.load_atomic())
    m["scope"]["since"] = args.since
    out = Path(args.out) / datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(m, indent=2, default=str), encoding="utf-8")
    (out / "metrics.md").write_text(render_markdown(m), encoding="utf-8")
    from evaluation.dashboard import render_dashboard
    (out / "dashboard.html").write_text(render_dashboard(m), encoding="utf-8")
    print(f"wrote {out}/metrics.json, metrics.md and dashboard.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
