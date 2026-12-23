"""Run the fixed synthetic association and citation protocol without any AWS credentials."""
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime, timedelta

from evaluation import ROOT
from evaluation.evidence.analyst import compare
from evaluation.intel.bedrock_brief import validate


def run():
    raw = (ROOT / "lab/analyst-trials.json").read_bytes()
    protocol = json.loads(raw)
    base = datetime(2026, 1, 1, tzinfo=UTC)
    totals = Counter(tp=0, fp=0, fn=0)
    failed = []
    for row in protocol["cases"]:
        left = {"resource": "r", "delivery_hash": "a", "verified": True, "event_time": base.isoformat()}
        right = {"resource": "r" if row["same_resource"] else "s", "delivery_hash": "a" if row.get("duplicate") else "b",
                 "verified": row.get("verified", True)}
        if row["seconds"] is not None:
            right["event_time"] = (base + timedelta(seconds=row["seconds"])).isoformat()
        for field in ("peer", "session"):
            if field in row:
                left[field + "_hash"], right[field + "_hash"] = row[field]
        observed = set(compare(left, right, protocol["max_gap_seconds"]))
        expected = set(row["expected"])
        totals.update(tp=len(observed & expected), fp=len(observed - expected), fn=len(expected - observed))
        if observed != expected:
            failed.append(row["id"])
    invalid = [i for i, trial in enumerate(protocol["ai_trials"])
               if (validate(trial["response"], 1) is not None) != trial["accepted"]]
    return {"protocol_sha256": hashlib.sha256(raw).hexdigest(), "scope": protocol["scope"],
            "association_trials": len(protocol["cases"]), "basis_labels": dict(totals), "failed_associations": failed,
            "citation_validator_trials": len(protocol["ai_trials"]), "failed_validations": invalid,
            "field_accuracy": None, "model_accuracy": None}


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    raise SystemExit(int(bool(result["failed_associations"] or result["failed_validations"])))
