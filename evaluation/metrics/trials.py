"""Shared gates for run attribution and predeclared expectations."""
from siemsoar.util import parse_iso

from simulation.catalog import case_in_run


def collector_id(rule):
    """ID in the Wazuh stream. Never use a native Suricata SID as its wrapper ID."""
    value = rule.get("wazuh_rule_id")
    if value is None and rule.get("engine") != "suricata":
        value = rule.get("rule_id")
    return str(value) if value is not None else None


def unique_collectors(metadata):
    groups = {}
    for key, rule in metadata.items():
        if rid := collector_id(rule):
            groups.setdefault(rid, []).append((key, rule))
    return {rid: entries[0] for rid, entries in groups.items() if len(entries) == 1}


def canary_ids(metadata):
    return frozenset(rid for rule in metadata.values() if rule.get("canary") and (rid := collector_id(rule)))


def attribute(case: dict, runs: list[dict]) -> tuple[dict | None, dict | None]:
    """(run, matched expectation) for a case: the single run it belongs to (catalog.case_in_run) and the expectation
    on its rule, if the run listed one. Overlapping runs on the same target make the case ambiguous: (None, None).
    A run whose execution failed is a candidate only when no executed run claims the case: it carried out nothing
    (lab session 3: a Stratus run that never started had no target, so its window also covered the next run's case)."""
    if (case.get("origin") or {}).get("run_id_conflict"):
        return None, None
    owners = [r for r in runs if case_in_run(case, r)]
    if len(owners) > 1:
        owners = [r for r in owners if not execution_failed(r)] or owners
    if len(owners) != 1:
        return None, None
    run = owners[0]
    matches = [e for e in run.get("expect", []) if str(e["rule_id"]) == str(case["rule_id"])
               and e["source"] == case["source"]]
    exp = matches[0] if len(matches) == 1 else None
    return run, exp


def execution_failed(run: dict) -> bool:
    """True when the scenario itself could not be carried out (SSM/atomic/Stratus error, failed `verify:` command).

    Such a run says nothing about detection: counting its expectations as false negatives would blame the rule for an
    attack that never happened.
    """
    if run.get("execution_error"):
        return True
    return any(c.get("name") == "execution" and not c.get("ok") for c in (run.get("result") or {}).get("checks", []))


def exclusion(run):
    """Shared gate for SIEM, SOAR, proposal and coverage metrics."""
    if (run.get("sample") or run.get("kind") == "guardduty_sample"
            or any(a.get("sample") for a in run.get("siem_alerts") or [])):
        return "sample"
    if run.get("evaluation_scope", "detection") != "detection" or run.get("canary"):
        return "pipeline_only"
    if run.get("kind") == "robustness":
        return "robustness"
    if execution_failed(run) or run.get("observation_error"):
        return "invalid_run"
    state = expectation_state(run)
    return None if state == "predeclared" else state


def expectation_state(run):
    recorded = run.get("predeclared")
    if not isinstance(recorded, dict):
        return "no_snapshot"
    before, start = parse_iso(recorded.get("recorded_at")), parse_iso(run.get("started_at"))
    if not before or not start or before > start:
        return "invalid_snapshot_time"
    if (not run.get("run_id") or not isinstance(run.get("malicious"), bool)
            or not isinstance(run.get("expect"), list)):
        return "unknown_truth"
    if recorded.get("malicious") is not run["malicious"]:
        return "changed_expectation"
    if any(recorded.get(k) != run.get(k) for k in ("run_id", "scenario", "expect", "kind")):
        return "changed_expectation"
    defaults = {"canary": False, "evaluation_scope": "detection", "techniques": []}
    if any(recorded.get(k, v) != run.get(k, v) for k, v in defaults.items()):
        return "changed_expectation"
    return "predeclared"
