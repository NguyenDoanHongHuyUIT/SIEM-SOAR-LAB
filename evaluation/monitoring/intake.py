"""Grouped investigation intake, without creating cases or sending messages."""
import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from evaluation.metrics.trials import collector_id
from evaluation.monitoring import intake_probe, routing
from evaluation.monitoring.posture import _run
from simulation.runner import INSTANCE_RE, Runner
from tools import labctl


def bindings(manifest, xml):
    result = {}
    for rule in manifest["rules"]:
        if rule["state"] == "deprecated":
            continue
        rid = collector_id(rule)
        tags = sorted(g for g in xml[int(rid)].groups if g.startswith(("siemsoar_", "resp_")))
        result[rid] = {"tags": tags, "sid": rule["rule_id"] if rule["engine"] == "suricata" else None,
                       "route": "shadow_" + rule["engine"] if rule["state"] == "shadow" else "forwarding_group"}
    return result


def collect(days=1, *, guard=None, cutoff=None):
    if type(days) is not int or not 1 <= days <= 7:
        raise ValueError("choose 1 to 7 UTC calendar days")
    now = datetime.now(UTC)
    end = cutoff or now
    if end.utcoffset() != timedelta(0) or end > now or end.date() != now.date():
        raise ValueError("cutoff must be UTC today and not in the future")
    start = end.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    runner = Runner()
    manager = runner.instance("wazuh-manager")
    sensor, = [i["id"] for i in labctl.instances() if i["role"] == "suricata-sensor"]
    if not INSTANCE_RE.fullmatch(sensor):
        raise ValueError("invalid sensor identifier")
    revision = runner.rules_release()
    s3 = runner.aws.client("s3")

    def read(path):
        with s3.get_object(Bucket=runner.rules_bucket, Key=f"releases/{revision}/{path}")["Body"] as stream:
            return stream.read()

    manifest, xml, network = routing.release(read, revision)
    if routing.compare(manifest, xml, network, routing.manager_groups())["issues"]:
        raise ValueError("ambiguous rule routing")
    mapping = bindings(manifest, xml)
    expected = next(f["sha256"] for f in manifest["files"] if f["path"] == routing.XML)
    if guard:
        guard(sensor, manager)
    result = _run(runner, manager,
                  f"observe({sensor!r}, {start.timestamp()}, {end.timestamp()}, {mapping!r}, {expected!r})", intake_probe)
    if revision != runner.rules_release():
        raise ValueError("published release changed during collection")
    shadow = []
    for rule in manifest["rules"]:
        if rule["state"] != "shadow":
            continue
        rid = collector_id(rule)
        matches = [g for g in result["groups"] if g["rule_id"] == rid and g["route"].startswith("shadow_")]
        amount = matches[0]["unique"] if matches else None if result["omitted_groups"] else 0
        shadow.append({"id": rule["id"], "origin": rule.get("origin", "unknown"), "collector_rule": rid,
                       "observed_unique": amount, "quality": "unassessed"})
    result.update(revision=revision, start=start.isoformat(), end_exclusive=end.isoformat(), shadow=shadow,
                  scope="retained_sensor_rows_only", labels="unknown", actions="none")
    result["partial"] = bool(set(result["files"].values()) != {"read"} or result["omitted_groups"]
                             or result["unparsed_vendor"] or result["unparsed_local"]
                             or result["counts"].get("malformed_records") or result["excluded"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=1)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = collect(args.days)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
