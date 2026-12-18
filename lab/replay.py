"""Measure pinned analysisd captures through local ingestion and versioned Moto evidence only."""
import argparse
import json
import os
import statistics
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from moto import mock_aws

from evaluation import ROOT
from lab.capture import inputs, sha


def validate_capture(plan_bytes, raw):
    plan = json.loads(plan_bytes)
    header, *rows = map(json.loads, raw.splitlines())
    if header["plan_sha256"] != sha(plan_bytes) or datetime.fromisoformat(header["started"]) <= datetime.fromisoformat(
            plan["frozen_at"]):
        raise ValueError("missing prior commitment")
    logs = inputs(plan)
    if len(rows) != len(logs):
        raise ValueError("incomplete capture")
    ids = set()
    for i, row in enumerate(rows):
        if row == {"timeout": True}:
            continue
        alert = row["alert"]
        if (alert["location"] != f"dacn-replay-{header['nonce']}-{i}" or alert["full_log"] != logs[i]
                or not alert.get("id") or alert["id"] in ids or alert["agent"]["id"] != "000"
                or datetime.fromisoformat(alert["timestamp"]) < datetime.fromisoformat(header["started"])
                or not 0 <= row["elapsed_ms"] <= plan["timeout_seconds"] * 1000 + 50):
            raise ValueError(f"wrong or duplicate input at {i}")
        ids.add(alert["id"])
    return plan, rows


def measure(plan, rows, store, bucket):
    from siemsoar import pipeline
    from siemsoar.analysis.explanation import decision_record, verify_evidence
    from siemsoar.detection.schema import normalize_event

    observed, cases, times = [], set(), []
    for spec, row in zip(plan["inputs"] * plan["repetitions"], rows, strict=True):
        if row.get("timeout"):
            observed.append({"expected_rule": spec["expected_rule"], "timeout": True, "passed": False})
            continue
        alert = normalize_event({"source": "siemsoar.wazuh", "detail": row["alert"]})
        result = pipeline.ingest(alert, store, start=lambda _: "local-stub")
        cases.add(result["case_id"])
        response = alert["response_plan"]
        actual = {"expected_rule": spec["expected_rule"], "rule": alert["rule_id"],
                  "requested": response.get("requested", response["type"]), "initial_plan": response["type"],
                  "elapsed_ms": row["elapsed_ms"], "ingest": result["action"]}
        actual["passed"] = (actual["rule"] == spec["expected_rule"] and actual["requested"] == spec["requested"]
                            and actual["initial_plan"] == spec["initial_plan"]
                            and "siemsoar_rev_" + plan["revision"] in alert["extra"]["groups"])
        observed.append(actual)
        times.append(row["elapsed_ms"])
    checks = []
    for cid in sorted(cases):
        record = decision_record(store.get_case(cid), store.list_audit(cid))
        verified = verify_evidence(record, bucket)
        origins = [record["origin"]] + [r["origin"] for r in record["history"] if r["action"] == "alert_deduplicated"]
        checks.append({"rule": record["rule_id"], "deliveries": len(origins), "verified": verified,
                       "collector_only": all(o["entity"]["state"] == plan["correlation"]["collector"] for o in origins)})
    passed = (bool(observed) and all(o["passed"] for o in observed)
              and sum(c["deliveries"] for c in checks) == len(rows)
              and all(c["verified"] and c["collector_only"] for c in checks))
    return {"observed": observed, "cases": checks, "passed": passed,
            "median_queue_to_file_ms": round(statistics.median(times), 3) if times else None}


def run(plan_bytes, raw):
    from siemsoar import aws
    from siemsoar.storage.store import CaseStore

    plan, rows = validate_capture(plan_bytes, raw)
    bucket = "local-replay"
    env = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1",
           "AWS_EC2_METADATA_DISABLED": "true", "EVIDENCE_BUCKET": bucket, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}
    with patch.dict(os.environ, env, clear=True), mock_aws():
        aws.reset()
        try:
            s3 = aws.client("s3")
            s3.create_bucket(Bucket=bucket)
            s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            table = aws.resource("dynamodb").create_table(
                TableName="replay", BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a in ("pk", "sk")])
            return {"mode": "isolated_wazuh_replay", "operational_metrics": False, "capture_sha256": sha(raw),
                    "plan_sha256": sha(plan_bytes), "assessed": datetime.now(UTC).isoformat(),
                    **measure(plan, rows, CaseStore(table.name), bucket)}
        finally:
            aws.reset()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    result = run((ROOT / "lab/replay.json").read_bytes(), args.capture.read_bytes())
    with args.out.open("x", encoding="utf8") as f:
        print(json.dumps(result, indent=2), file=f)
    raise SystemExit(0 if result["passed"] else 1)
