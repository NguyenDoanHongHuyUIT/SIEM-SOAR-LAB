"""Release-specific SIEM evidence shared by shadow and ATT&CK reports."""
import re
from collections import Counter
from datetime import timedelta

from evaluation.metrics import releases
from evaluation.metrics.trials import collector_id, unique_collectors
from evaluation.validation import _time, observed_release


def trial_rates(labels):
    def ratio(event, other):
        count = len(labels.get(event, []))
        total = count + len(labels.get(other, []))
        return {"count": count, "trials": total, "rate": count / total if total else None}

    return {"detection": ratio("hit", "miss"), "benign_trigger": ratio("false_positive", "quiet")}


def observation_error(run):
    alerts = run.get("siem_alerts")
    settle = run.get("settle_seconds")
    if not isinstance(alerts, list) or type(settle) is not int or not 1 <= settle <= 3600:
        return "missing_observation_window"
    # Match simulation.runner.in_window, including its clock-skew allowance.
    start = _time(run["started_at"]) - timedelta(seconds=5)
    stop = _time(run["ended_at"]) + timedelta(seconds=settle)
    if any(not isinstance(a, dict) or not str(a.get("rule_id")).isdigit() or not _time(a.get("timestamp"))
           or not start <= _time(a["timestamp"]) <= stop for a in alerts):
        return "invalid_observation"
    return None


def rule_evidence(runs, trials, meta):
    """Keep releases separate. A wrapper ID alone does not establish the native signature."""
    eligible = {t["run_id"] for t in trials}
    index = unique_collectors(meta)
    rows, skipped = {}, Counter()
    for key, rule in meta.items():
        rid = collector_id(rule)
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
        if reason := observation_error(run):
            skipped[reason] += 1
            continue
        revision = observed_release(alerts, sha)["state"]
        seen = {str(a["rule_id"]) for a in alerts}
        for e in run["expect"]:
            if e.get("optional") or e["source"] not in {"wazuh", "suricata"}:
                continue
            rid = str(e["rule_id"])
            if rid not in index:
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
