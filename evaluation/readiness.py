"""Read-only evidence and ATT&CK review. No dispatch, lab setup or external intelligence calls."""
import argparse
import hashlib
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from siemsoar.analysis import scope
from siemsoar.decision import playbooks
from siemsoar.decision.policy import policy_digest

from evaluation import ROOT
from evaluation.evidence.case_context import asset, feedback, timeline
from evaluation.evidence.correlation import evidence_reader
from evaluation.evidence.provenance import lineage, live_history
from evaluation.evidence.source_check import reader
from evaluation.metrics.detection import rule_evidence
from evaluation.metrics.trials import canary_ids, collector_id
from evaluation.validation import validate
from simulation.catalog import EVIDENCE_KINDS, GD_MAPPING, load_scenarios
from tools import rulesctl


def integrity(cases, client=None, bucket=None):
    """Discard any supplied verification before measuring. Legacy object matches are never promoted."""
    for case in cases:
        case.pop("source_check", None)
        for event in case.get("audit") or []:
            event.pop("source_check", None)
    replay = None
    if client and bucket:
        reader(client, bucket)(cases)
        replay = evidence_reader(client, bucket)
    rows = []
    for case in cases:
        chain = lineage(case)
        entries = [(case, case)] + [(a.get("detail") or {}, a) for a in case.get("audit") or []
                                    if a.get("action") == "alert_deduplicated"]
        for (record, checked), link in zip(entries, chain["links"], strict=True):
            origin = record.get("origin") or {}
            ref = origin.get("evidence") or {}
            check = checked.get("source_check") or {}
            if check.get("time_mismatch") and check.get("state") == "match":
                state = "time_mismatch"
            elif link["integrity"] in {"conflict", "duplicate"}:
                state = check.get("state") if check.get("state", "").endswith("_mismatch") else "conflict"
            elif chain["state"] == "conflict":
                state = "case_conflict"
            elif ref.get("truncated"):
                state = "truncated"
            elif not ref.get("key") or not ref.get("sha256"):
                state = "missing_reference"
            elif ref.get("version_id") in (None, "", "null"):
                state = "unversioned"
            elif not replay:
                state = "not_checked"
            elif link["integrity"] != "verified" or not link["delivery_hash"]:
                state = "unconfirmed"
            elif not origin.get("entity"):
                state = "missing_identity"
            elif not any(a.get("action") == "case_created" for a in case.get("audit") or []):
                state = "missing_creation_audit"
            else:
                state = replay(origin, link["event_time"]) or "verified"
            rows.append({"case_id": case["case_id"], "opening": record is case, "source": link["source"],
                         "delivery_hash": link["delivery_hash"], "state": state, "projection": check.get("state"),
                         "versioned_digest_match": bool(check.get("digest_verified") and check.get("versioned")),
                         "sample": case.get("sample")})
    counts = Counter(r["delivery_hash"] for r in rows if r["delivery_hash"])
    for row in rows:
        if counts[row["delivery_hash"]] > 1:
            row["state"] = "duplicate"
    return {"counts": Counter(r["state"] for r in rows), "rows": rows}


def coverage(meta, reference, scenarios, runs, validation, cases, receipts):
    """Credit only exact, mandatory, single-technique observations from the same rule revision."""
    by_rule = defaultdict(list)
    unknown = []
    for key, spec in sorted(meta.items()):
        source = spec["engine"]
        rid = collector_id(spec)
        if not rid:
            unknown.append({"rule": key, "reason": "missing_collector_id"})
            continue
        mappings = spec.get("mitre") or []
        if not mappings:
            unknown.append({"rule": key, "reason": "no_mapping"})
        for technique in mappings:
            ref = reference["techniques"].get(technique)
            if ref is None or ref.get("deprecated") or ref.get("revoked"):
                unknown.append({"rule": key, "technique": technique, "reason": "not_current"})
                continue
            by_rule[source, rid].append({"rule": key, "technique": technique, "state": spec["state"],
                                         "data_source": spec.get("data_source")})
    verified = {r["case_id"] for r in receipts["rows"] if r["opening"] and r["state"] == "verified"}
    run_index = {r["run_id"]: r for r in runs if r.get("run_id")}
    case_index = {c["case_id"]: c for c in cases}
    hits, misses = defaultdict(list), defaultdict(list)
    evidence = rule_evidence(runs, validation["trials"], meta)["rules"]
    excluded = Counter()
    for trial in validation["trials"]:
        run = run_index[trial["run_id"]]
        scenario = scenarios.get(run.get("scenario"), {})
        techniques = run.get("techniques") or []
        if (not trial["malicious"] or len(techniques) != 1 or run["kind"] not in EVIDENCE_KINDS
                or not scenario.get("evidence") or scenario.get("kind") != run["kind"]
                or scenario.get("techniques") != techniques or scenario.get("expect") != run["expect"]):
            continue
        t = techniques[0]
        for row in trial["rows"]:
            if row["label"] not in {"tp", "fn"}:
                continue
            key = row["source"], row["rule_id"]
            specs = [r for r in by_rule.get(key, []) if r["technique"] == t and r["state"] in {"active", "enforce"}]
            if len(specs) != 1:
                continue
            release = run.get("rules_release") or ""
            observations = evidence[specs[0]["rule"]]["releases"].get(release, {})
            seen = "hit" if row.get("siem_rule_seen") else "miss"
            if trial["run_id"] not in observations.get(seen, []):
                excluded["unverified_siem_observation"] += 1
                continue
            if row["label"] == "fn":
                misses[t].append(trial["run_id"])
                continue
            for cid in row["case_ids"]:
                case = case_index[cid]
                revision = (case.get("origin") or {}).get("rule_revision")
                if (cid in verified and case.get("dry_run") is False and row.get("siem_rule_seen") is True
                        and revision == release):
                    hits[t].append({"run_id": trial["run_id"], "case_id": cid, "release": release,
                                    "rule": specs[0]["rule"]})
                else:
                    excluded["unverified_case_or_version"] += 1
    mapped = defaultdict(list)
    for (source, rid), specs in by_rule.items():
        for spec in specs:
            mapped[spec["technique"]].append({**spec, "source": source, "rule_id": rid})
    rows = []
    for t, ref in sorted(reference["techniques"].items()):
        if ref.get("deprecated") or ref.get("revoked"):
            continue
        active = any(r["state"] in {"active", "enforce"} for r in mapped[t])
        state = ("verified" if hits[t] and not misses[t] else "partial" if misses[t] else
                 "configured" if active else "partial" if mapped[t] else "unsupported")
        gap = ("observed_miss" if misses[t] else "verified" if hits[t] else
               "active_unverified" if active else
               "shadow_only" if any(r["state"] == "shadow" for r in mapped[t]) else
               "inactive_only" if mapped[t] else "no_project_mapping")
        rows.append({"technique": t, "name": ref["name"], "state": state, "gap": gap,
                     "rules": mapped[t], "hits": hits[t], "missed_trials": misses[t]})
    return {"scope": "project_rule_metadata", "attack_version": reference["attack_version"],
            "counts": Counter(row["state"] for row in rows), "unknown_mappings": unknown, "rows": rows,
            "gaps": Counter(row["gap"] for row in rows), "excluded_observations": excluded}


def native_coverage(reference, runs, trials, cases, receipts):
    mapping = json.loads(GD_MAPPING.read_bytes())
    active = json.loads((ROOT / "rules/reference/guardduty-finding-types.json").read_bytes())["active"]
    eligible = {r["case_id"] for r in receipts["rows"] if r["opening"] and r["state"] == "verified"}
    origins = {c["case_id"]: c for c in cases}
    scenarios = load_scenarios()
    index = {r["run_id"]: r for r in runs if r.get("run_id")}
    matches = defaultdict(list)
    for trial in trials["trials"]:
        run = index[trial["run_id"]]
        spec = scenarios.get(run["scenario"], {})
        if (not trial["malicious"] or run["kind"] != "stratus" or spec.get("kind") != "stratus"
                or spec.get("expect") != run["expect"] or spec.get("techniques") != run.get("techniques")
                or len(run.get("techniques") or []) != 1):
            continue
        for row in trial["rows"]:
            if row["source"] == "guardduty" and row["label"] == "tp":
                for cid in row["case_ids"]:
                    if cid in eligible and origins[cid].get("dry_run") is False:
                        matches[row["rule_id"], run["techniques"][0]].append({"case_id": cid, "run_id": run["run_id"]})
    rows = []
    for fid in sorted(active):
        valid = []
        for t in mapping["finding_types"].get(fid, []):
            ref = reference["techniques"].get(t)
            if ref and not ref.get("deprecated") and not ref.get("revoked"):
                valid.append({"technique": t, "verified_hits": matches[fid, t]})
        rows.append({"finding_type": fid, "links": valid, "mapping": "exact" if valid else "unknown"})
    return {"scope": "guardduty_catalog_only", "source": mapping["source"], "release": mapping["framework_release"],
            "counts": Counter(r["mapping"] for r in rows), "rows": rows}


def build(cases, runs, client=None, bucket=None):
    meta = rulesctl.load_metadata()
    reference = (ROOT / "rules/reference/attack-enterprise-20.0.json").read_bytes()
    receipts = integrity(cases, client, bucket)
    trials = validate(cases, runs, canary_ids(meta))
    decisions = []
    for case in cases:
        preview = playbooks.preview(case)
        decisions.append({"case_id": case["case_id"], "binding": preview["state"],
                          "scope_consistent": scope.consistent(case, policy_digest())
                          if preview["state"] == "matched" else None})
    return {"created_at": datetime.now(UTC).isoformat(), "reference_sha256": hashlib.sha256(reference).hexdigest(),
            "integrity": receipts, "trials": trials, "workflow_sha256": playbooks.revision(), "decisions": decisions,
            "native": native_coverage(json.loads(reference), runs, trials, cases, receipts),
            "coverage": coverage(meta, json.loads(reference), load_scenarios(), runs, trials, cases, receipts),
            "assets": [asset(c) for c in cases], "timeline": timeline(cases), "feedback": feedback(cases)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--live", action="store_true", help="read case history from DynamoDB")
    ap.add_argument("--verify-bucket", help="also read S3 object versions")
    args = ap.parse_args(argv)
    if args.verify_bucket and not args.live:
        ap.error("--verify-bucket requires --live")
    cases, runs, client = [], [], None
    if args.live:
        from siemsoar import aws
        cases, runs = live_history("siemsoar")
        if args.verify_bucket:
            client = aws.client("s3")
    report = build(cases, runs, client, args.verify_bucket)
    report["mode"] = "live" if args.live else "catalog_only"
    with args.out.open("x", encoding="utf8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: report[k]["counts"] for k in ("coverage", "native", "integrity", "feedback")}))


if __name__ == "__main__":
    main()
