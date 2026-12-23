"""Read a current, sensor-scoped snapshot. Never use it as evidence of conditions before collection."""
import argparse
import hashlib
import json
import re
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from botocore.exceptions import ClientError
from siemsoar import aws
from siemsoar.analysis import asset_snapshot, triage
from siemsoar.detection.entities import fingerprint

from evaluation.evidence.provenance import live_history
from evaluation.monitoring import posture_probe, wazuh_probe
from evaluation.monitoring.wazuh_review import assess_sca, summary
from evaluation.readiness import integrity
from simulation.runner import Runner


def link(cases, receipts, subject, now):
    verified = {row["case_id"] for row in receipts["rows"] if row["opening"] and row["state"] == "verified"}
    excluded, linked = Counter(), []
    for case in cases:
        reason = triage.quality(case)
        if reason == "eligible":
            if case["case_id"] not in verified:
                reason = "unverified_opening"
            elif case["origin"]["entity"]["entity_hash"] != subject:
                reason = "other_asset"
            elif datetime.fromisoformat(case["event_time"]) > now:
                reason = "future_event"
            else:
                linked.append({"case_id": case["case_id"], "event_time": case["event_time"],
                               "source": case["source"], "rule_id": case["rule_id"]})
                continue
        excluded[reason] += 1
    return {"scope": "same_asset_current_context_only", "excluded": excluded,
            "linked": len(linked), "by_source": Counter(c["source"] for c in linked), "cases": linked}


def _run(runner, node, expression, *modules):
    source = "\n".join(Path(module.__file__).read_text(encoding="utf8") for module in modules)
    script = "python3 - <<'PY'\n" + source + "\nprint(json.dumps(" + expression + ",separators=(',',':')))\nPY"
    return json.loads(runner.ssm_run(node, [script]))


def totals_agree(engines, files):
    if (not engines or len(engines) != 1 or not files
            or any(f is None or "unclassified" in f for f in files.values())):
        return None
    return sum(sum(f.values()) for f in files.values()) == engines[0]["rules_loaded"]


class ObservationRejected(ValueError):
    """Only use constant reason codes safe for the session log."""


def projection(report, subject):
    """The only fields publishable to Enrich. No case IDs, addresses, tags or individual findings."""
    sca = report["sca"]
    if not sca["usable"]:
        raise ObservationRejected("sca_predates_boot" if sca.get("predates_boot") else "sca_unverified")
    if not (report["xml_sha256_matches"] and report["managed_sha256_matches"]):
        raise ObservationRejected("rule_digest_mismatch")
    if not report["sensor"].get("syscollector_finished"):
        raise ObservationRejected("inventory_not_ready")
    scan = datetime.strptime(report["sensor"]["syscollector_finished"], "%Y/%m/%d %H:%M:%S").replace(tzinfo=UTC)
    inventory = report["inventory"]
    counts = {k: inventory[k]["rows"] for k in ("packages", "services", "processes")}
    if any(v is None for v in counts.values()) or not inventory["operating_system"]["rows"]:
        raise ObservationRejected("incomplete_inventory")
    index = report["vulnerabilities"]
    counts.update(cis_passed=sca["passed"], cis_failed=sca["failed"], cis_not_applicable=sca["invalid"],
                  vulnerability_documents=index["documents"] if index["state"] == "read" else None)
    row = {"schema": "asset-v1", "subject": subject, "collected_at": report["collected_at"],
           "cis_at": sca["manager_end"], "cis_policy_sha256": sca["sha256"], "inventory_at": scan.isoformat(),
           "interval_seconds": report["interval_seconds"], "counts": counts}
    if asset_snapshot.validate(row, subject) <= datetime.now(UTC):
        raise ObservationRejected("inventory_already_due_for_refresh")
    return row


def _previous(s3, bucket, subject):
    try:
        obj = s3.get_object(Bucket=bucket, Key=asset_snapshot.object_key(subject))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchKey":
            return None, {"IfNoneMatch": "*"}
        raise
    with closing(obj["Body"]) as stream:
        raw = stream.read(asset_snapshot.MAX_BYTES + 1)
    if len(raw) > asset_snapshot.MAX_BYTES or obj.get("VersionId") in (None, "", "null"):
        raise ObservationRejected("invalid_prior_version")
    previous = json.loads(raw)
    asset_snapshot.validate(previous, subject)
    return (previous, hashlib.sha256(raw).hexdigest()), {"IfMatch": obj["ETag"]}


def publish(s3, bucket, report, subject, *, guard=None):
    row = projection(report, subject)
    if s3.get_bucket_versioning(Bucket=bucket).get("Status") != "Enabled":
        raise ObservationRejected("versioned_snapshot_storage_required")
    conditions, extra = {}, {}
    if guard:
        prior, conditions = _previous(s3, bucket, subject)
        guard()
        expires = asset_snapshot.validate(row, subject)
        if expires <= datetime.now(UTC):
            raise ObservationRejected("expired_during_collection")
        extra = {"expires_at": expires.isoformat(), "state": "published"}
        if prior:
            previous, digest = prior
            fields = ("inventory_at", "cis_at", "collected_at")
            if any(triage._time(row[k]) < triage._time(previous[k]) for k in fields):
                raise ObservationRejected("observation_regressed")
            if all(row[k] == previous[k] for k in fields[:2]) and row["interval_seconds"] == previous["interval_seconds"]:
                return {**extra, "state": "unchanged", "sha256": digest}
    raw = json.dumps(row, separators=(",", ":"), sort_keys=True).encode()
    response = s3.put_object(Bucket=bucket, Key=asset_snapshot.object_key(subject), Body=raw,
                             ContentType="application/json", ChecksumAlgorithm="SHA256", **conditions)
    version = response.get("VersionId")
    if not version or version == "null":
        raise ObservationRejected("missing_snapshot_version")
    return {**extra, "version_id": version, "sha256": hashlib.sha256(raw).hexdigest()}


def collect(index_count=False, *, publish_snapshot=False, include_history=True, refresh_guard=None):
    runner = Runner()
    host = runner.instance("suricata-sensor")
    manager = runner.instance("wazuh-manager")
    revision = runner.rules_release()
    if not re.fullmatch("[0-9a-f]{40}", revision or ""):
        raise ObservationRejected("published_release_unavailable")
    data = _run(runner, manager, f"manager(agent_id({host!r}),sca,{index_count!r})", wazuh_probe, posture_probe)
    policy = data["sca"]["policy"]
    if not re.fullmatch(r"cis_[a-zA-Z0-9_-]+", policy):
        raise ObservationRejected("invalid_policy_filename")
    data.update(_run(runner, host, f"sensor({policy!r})", posture_probe))
    now = datetime.now(UTC)
    data.update(collected_at=now.isoformat(), published=revision)
    assess_sca(data)
    report = summary(data)
    report["capture_health"] = data.get("capture_health", {"state": "unavailable"})
    report["suricata_totals_agree"] = totals_agree(data["suricata_engines"], data["suricata_files"])
    s3 = aws.client("s3")
    for key, path in (("xml_sha256", "wazuh/siemsoar_rules.xml"), ("managed_sha256", "suricata/siemsoar.rules")):
        obj = s3.get_object(Bucket=runner.rules_bucket, Key=f"releases/{revision}/{path}")
        report[key + "_matches"] = hashlib.sha256(obj["Body"].read()).hexdigest() == data[key]
    if runner.rules_release() != revision:
        raise ObservationRejected("release_changed_during_collection")
    account = aws.client("sts").get_caller_identity()["Account"]
    subject = fingerprint("ec2_instance", account, aws.region(), host)
    config = aws.client("lambda").get_function_configuration(FunctionName="siemsoar-ingest")["Environment"]["Variables"]
    report["context"] = {"scope": "not_requested"}
    if include_history:
        cases, _ = live_history()
        report["context"] = link(cases, integrity(cases, s3, config["EVIDENCE_BUCKET"]), subject, now)
    if publish_snapshot:
        guard = (lambda: refresh_guard(host, manager)) if refresh_guard else None
        report["publication"] = publish(s3, config["EVIDENCE_BUCKET"], report, subject, guard=guard)
    return report


def public(report):
    return {**{k: v for k, v in report.items() if k != "publication"},
            "context": {k: v for k, v in report["context"].items() if k != "cases"}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--index-count", action="store_true", help="read one aggregate using the Manager's local indexer cert")
    parser.add_argument("--include-cases", action="store_true", help="private only, include verified case references")
    parser.add_argument("--publish", action="store_true", help="publish the bounded observation to versioned evidence storage")
    args = parser.parse_args()
    result = collect(args.index_count, publish_snapshot=args.publish, include_history=not args.publish or args.include_cases)
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result if args.include_cases else public(result), stream, indent=2)
        stream.write("\n")
