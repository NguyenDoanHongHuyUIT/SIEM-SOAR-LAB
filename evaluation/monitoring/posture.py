"""Read a current, sensor-scoped snapshot. Never use it as evidence of conditions before collection."""
import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from siemsoar import aws
from siemsoar.analysis import triage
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


def collect(index_count=False):
    runner = Runner()
    host = runner.instance("suricata-sensor")
    manager = runner.instance("wazuh-manager")
    revision = runner.rules_release()
    if not re.fullmatch("[0-9a-f]{40}", revision or ""):
        raise ValueError("published release unavailable")
    data = _run(runner, manager, f"manager(agent_id({host!r}),sca,{index_count!r})", wazuh_probe, posture_probe)
    policy = data["sca"]["policy"]
    if not re.fullmatch(r"cis_[a-zA-Z0-9_-]+", policy):
        raise ValueError("invalid policy filename")
    data.update(_run(runner, host, f"sensor({policy!r})", posture_probe))
    now = datetime.now(UTC)
    data.update(collected_at=now.isoformat(), published=revision)
    assess_sca(data)
    report = summary(data)
    report["suricata_totals_agree"] = totals_agree(data["suricata_engines"], data["suricata_files"])
    s3 = aws.client("s3")
    for key, path in (("xml_sha256", "wazuh/siemsoar_rules.xml"), ("managed_sha256", "suricata/siemsoar.rules")):
        obj = s3.get_object(Bucket=runner.rules_bucket, Key=f"releases/{revision}/{path}")
        report[key + "_matches"] = hashlib.sha256(obj["Body"].read()).hexdigest() == data[key]
    if runner.rules_release() != revision:
        raise ValueError("release changed during collection")
    account = aws.client("sts").get_caller_identity()["Account"]
    subject = fingerprint("ec2_instance", account, aws.region(), host)
    config = aws.client("lambda").get_function_configuration(FunctionName="siemsoar-ingest")["Environment"]["Variables"]
    cases, _ = live_history()
    report["context"] = link(cases, integrity(cases, s3, config["EVIDENCE_BUCKET"]), subject, now)
    return report


def public(report):
    return {**report, "context": {k: v for k, v in report["context"].items() if k != "cases"}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--index-count", action="store_true", help="read one aggregate using the Manager's local indexer cert")
    parser.add_argument("--include-cases", action="store_true", help="private only, include verified case references")
    args = parser.parse_args()
    result = collect(args.index_count)
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result if args.include_cases else public(result), stream, indent=2)
        stream.write("\n")
