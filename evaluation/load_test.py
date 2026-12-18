"""Local synthetic delivery benchmark. No real AWS clients, decisions or network traffic."""
import argparse
import json
import os
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from evaluation.metrics.statistics import percentile

MACHINE = "arn:aws:states:us-east-1:123456789012:stateMachine:local"


def _execution(cid):
    return MACHINE.replace(":stateMachine:", ":execution:") + ":" + cid


def _matches_dispatch(case, request, calls):
    cid = case["case_id"]
    payload = request.get("payload")
    try:
        body = json.loads(payload)
    except (ValueError, TypeError):
        return False
    return (isinstance(body, dict) and body.get("case_id") == cid and isinstance(body.get("config"), dict)
            and calls == [{"stateMachineArn": MACHINE, "name": cid, "input": request.get("payload")}]
            and request.get("machine") == MACHINE and case.get("execution_arn") == _execution(cid)
            and bool(case.get("dispatch_confirmed_at")))


LEVELS = (10, 100, 500, 1000, 5000)


def _worker(args):
    from moto import mock_aws
    from siemsoar import aws, pipeline
    from siemsoar.detection import schema
    from siemsoar.storage.store import CaseStore

    from tests.fixtures.events import guardduty_instance

    offset, volume = args
    elapsed, counts = [], Counter()
    with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                    "AWS_DEFAULT_REGION": "us-east-1", "AWS_EC2_METADATA_DISABLED": "true",
                    "CASES_TABLE": "lab-local", "STATE_MACHINE_ARN": MACHINE,
                    "NAME_PREFIX": "local", "EVIDENCE_BUCKET": "local-evidence",
                    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}, clear=True), mock_aws():
        aws.reset()
        try:
            s3 = aws.client("s3")
            s3.create_bucket(Bucket="local-evidence")
            s3.put_bucket_versioning(Bucket="local-evidence", VersioningConfiguration={"Status": "Enabled"})
            # Only stub the remote call. Exercise the same dispatch path as the handler.
            def capture(**kwargs):
                started.append(kwargs)
                return {"executionArn": _execution(kwargs["name"])}

            aws.client("stepfunctions").start_execution = capture
            for batch in range(0, volume, 20):
                table = aws.resource("dynamodb").create_table(
                    TableName=f"lab-{batch}", BillingMode="PAY_PER_REQUEST",
                    KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                    AttributeDefinitions=[{"AttributeName": a, "AttributeType": "S"} for a in ("pk", "sk")])
                store = CaseStore(table.name)
                size = min(20, volume - batch)
                ids = [f"local-{offset + batch + i}" for i in range((size + 1) // 2)]
                counts["expected_unique"] += len(ids)
                counts["expected_cases"] += 1
                started = []
                for fid in (ids + ids)[:size]:
                    event = guardduty_instance(fid=fid, sample=True)
                    begin = perf_counter()
                    try:
                        out = pipeline.ingest(schema.normalize_event(event), store)
                        counts[out["action"]] += 1
                    except Exception as err:
                        counts["errors"] += 1
                        counts[f"error.{type(err).__name__}"] += 1
                    elapsed.append((perf_counter() - begin) * 1000)
                counts["workflow_stub_calls"] += len(started)
                observed = []
                for case in store.list_cases():
                    key = {"pk": "DISPATCH#" + case["case_id"], "sk": "DISPATCH"}
                    request = table.get_item(Key=key, ConsistentRead=True).get("Item", {})
                    counts["dispatch_mismatch"] += int(not _matches_dispatch(case, request, started))
                    audit = store.list_audit(case["case_id"])
                    merged = [r["detail"] for r in audit if r["action"] == "alert_deduplicated"]
                    alerts = [case, *merged]
                    observed.extend(a["source_id"] for a in alerts)
                    counts["missing_version"] += sum(not (a["origin"].get("evidence") or {}).get("version_id")
                                                     for a in alerts)
                    counts["audit_mismatch"] += int(len(alerts) != case["alert_count"] or
                                                    sum(a["action"] == "case_created" for a in audit) != 1)
                counts["missing_unique"] += len(set(ids) - set(observed))
                counts["unexpected"] += len(set(observed) - set(ids))
                counts["repeated_records"] += len(observed) - len(set(observed))
                table.delete()
        finally:
            aws.reset()
    return elapsed, counts


def measure(n, pool, workers):
    # Independent tables bound Moto's full-table rollback copies. No shared-writer throughput claim.
    blocks = (n + 19) // 20
    chunks = []
    active = min(workers, blocks)
    for i in range(active):
        lo, hi = i * blocks // active, (i + 1) * blocks // active
        chunks.append((lo * 20, min(hi * 20, n) - lo * 20))
    begin = perf_counter()
    elapsed, counts = [], Counter()
    for times, result in pool.map(_worker, chunks):
        elapsed.extend(times)
        counts.update(result)
    seconds = perf_counter() - begin
    ok = (len(elapsed) == n and counts["created"] == counts["expected_cases"] == counts["workflow_stub_calls"]
          and counts["deduplicated"] == counts["expected_unique"] - counts["expected_cases"]
          and counts["duplicate_delivery"] == n - counts["expected_unique"]
          and not any(counts[k] for k in ("missing_unique", "repeated_records", "audit_mismatch", "dispatch_mismatch", "errors",
                                          "unexpected", "missing_version")))
    return {"events": n, "workers": len(chunks), "elapsed_s": round(seconds, 3), "eps": round(n / seconds, 2),
            "latency_ms": {f"p{k}": percentile(elapsed, k) for k in (50, 95, 99)}, "counts": counts,
            "loss_fraction": counts["missing_unique"] / counts["expected_unique"], "passed": ok,
            "aws_throttles": None, "aws_cost": None}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--levels", nargs="+", type=int, choices=LEVELS, default=LEVELS)
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    with args.out.open("x", encoding="utf8") as out, ProcessPoolExecutor(max_workers=args.workers) as pool:
        for n in args.levels:
            row = {"dispatch_check": "committed_request_v1", "mode": "moto_independent_batches", "batch_size": 20,
                   **measure(n, pool, args.workers)}
            print(json.dumps(row), file=out, flush=True)
            print(n, row["passed"], row["eps"], flush=True)
            if not row["passed"]:
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
