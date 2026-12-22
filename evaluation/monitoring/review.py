"""Read-only review of shadow rules and retrospective context. No verdicts or lifecycle writes."""
import argparse
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from siemsoar import aws
from siemsoar.analysis import triage
from siemsoar.storage.store import CaseStore

from evaluation.evidence.provenance import live_history
from evaluation.metrics.detection import rule_evidence, trial_rates
from evaluation.metrics.trials import canary_ids
from evaluation.monitoring.receipts import receipt
from evaluation.validation import validate
from tools import release, rulesctl


def shadow_rows(evidence, published):
    for key, row in sorted(evidence["rules"].items()):
        if row["current_state"] != "shadow":
            continue
        rates = row["rates"].get(published, trial_rates({}))
        reasons = []
        if not rates["detection"]["count"]:
            reasons.append("no_verified_hit")
        if not rates["benign_trigger"]["trials"]:
            reasons.append("no_verified_negative_control")
        if rates["benign_trigger"]["count"]:
            reasons.append("benign_trigger_observed")
        if row["response"] != "none":
            reasons.append("response_requires_separate_review")
        yield {"rule": key, "collector_id": row["collector_id"], "response": row["response"],
               "published_rates": rates, "unverified": {
                   sha: {reason: trial_rates(labels) for reason, labels in groups.items()}
                   for sha, groups in row["unverified"].items()},
               "review": "hold" if reasons else "manual_notification_review", "reasons": reasons}


def context_rows(cases, config, client, table):
    for case in cases:
        if triage.quality(case) != "eligible":
            continue
        audit = receipt(case, config["STATE_MACHINE_ARN"], config["EVIDENCE_BUCKET"], client)
        row = {"source": case["source"], "rule": case["rule_id"], "path": audit["workflow"],
               "evidence_verified": audit["evidence_verified"]}
        if audit["evidence_verified"] and audit["workflow"] == "entered":
            result = triage.analyze(table, case)
            row.update(history=result["history"]["state"], cloudtrail=result["cloudtrail"]["state"],
                       events=Counter(r["event_name"] for r in result["cloudtrail"]["rows"]),
                       related=Counter(r["source"] for r in result["history"]["rows"]),
                       replay=triage.replay(result, case["source"]), recommendation=result["recommendation"])
        yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    cases, runs = live_history()
    meta = rulesctl.load_metadata()
    validation = validate(cases, runs, canary_ids(meta))
    evidence = rule_evidence(runs, validation["trials"], meta)
    published = release.get_current(release.bucket_name("siemsoar"))
    config = aws.client("lambda").get_function_configuration(FunctionName="siemsoar-ingest")["Environment"]["Variables"]
    client = aws.client("stepfunctions")
    report = {"created_at": datetime.now(UTC).isoformat(), "published": published, "runs": len(runs),
              "eligible_trials": len(validation["trials"]), "excluded": validation["exclusion_counts"],
              "skipped": evidence["skipped"], "shadow": list(shadow_rows(evidence, published)),
              "case_quality": Counter(triage.quality(case) for case in cases), "logic_sha256": triage.LOGIC,
              "retrospective_only": list(context_rows(cases, config, client, CaseStore().table))}
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
