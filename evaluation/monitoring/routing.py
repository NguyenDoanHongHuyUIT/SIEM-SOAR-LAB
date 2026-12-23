"""Compare the published managed rules with the checked-out manager filter and live EventBridge targets."""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from evaluation import ROOT
from evaluation.metrics.trials import collector_id
from tools import rulesctl

XML = "wazuh/siemsoar_rules.xml"
NETWORK = "suricata/siemsoar.rules"


def release(read, revision):
    if not isinstance(revision, str) or not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("invalid published revision")
    manifest = json.loads(read("manifest.json"))
    if manifest["sha"] != revision:
        raise ValueError("release pointer mismatch")
    files = {}
    for path in (XML, NETWORK):
        rows = [f for f in manifest["files"] if f["path"] == path]
        raw = read(path)
        if len(rows) != 1 or rows[0]["sha256"] != hashlib.sha256(raw).hexdigest() or rows[0]["bytes"] != len(raw):
            raise ValueError(f"artifact mismatch: {path}")
        files[path] = raw.decode("utf8")
    return manifest, rulesctl.parse_wazuh_xml(files[XML]), rulesctl.parse_suricata_rules(files[NETWORK])


def manager_groups():
    root = ET.parse(ROOT / "infra/hosts/wazuh/ossec_manager_additions.xml")  # noqa: S314 - repository configuration
    matches = root.findall("./integration[name='custom-eventbridge']/group")
    if len(matches) != 1 or not matches[0].text:
        raise ValueError("ambiguous manager filter")
    return {name.strip() for name in matches[0].text.split(",")}


def compare(manifest, xml, network, groups):
    counts = Counter()
    routes, issues = [], []
    used, sids = set(), set()
    for item in manifest["rules"]:
        engine, state = item["engine"], item["state"]
        if state == "deprecated":
            continue
        rid = collector_id(item)
        if not rid or not rid.isdigit() or int(rid) in used or int(rid) not in xml:
            raise ValueError("missing or ambiguous collector mapping")
        rule = xml[int(rid)]
        used.add(rule.id)
        if engine not in ("wazuh", "suricata") or state not in rulesctl.STATES:
            raise ValueError("unsupported engine or state")
        expected = {"siemsoar_" + state, "resp_" + item["response"], "siemsoar_rev_" + manifest["sha"]}
        observed = {g for g in rule.groups if g.startswith(("siemsoar_", "resp_"))}
        forwarded = bool(set(rule.groups) & groups)
        valid = (observed == expected and sorted(rule.mitre) == sorted(item["mitre"])
                 and forwarded == (state in {"active", "enforce"}))
        if engine == "suricata":
            sid = item["rule_id"]
            fields = rule.element.findall("field[@name='alert.signature_id']")
            valid = (valid and sid in network and sid not in sids and len(fields) == 1
                     and fields[0].text == f"^{sid}$" and "suricata" in rule.groups)
            sids.add(sid)
        else:
            valid = (valid and "suricata" not in rule.groups and rule.id == item["rule_id"]
                     and sorted(item["wraps"]) == [n for n in rule.parents if n not in rulesctl.WAZUH_RANGE])
        if not valid:
            issues.append(item["id"])
            continue
        counts[f"{engine}.{state}"] += 1
        if forwarded:
            routes.append({"engine": engine, "collector_rule": rule.id, "native_id": item["rule_id"],
                           "origin": item.get("origin", "unknown"), "parents": rule.parents, "mitre": rule.mitre})
    if used != set(xml) or sids != set(network):
        raise ValueError("unmapped compiled rules")
    if groups != {"siemsoar_active", "siemsoar_enforce"}:
        issues.append("manager_filter")
    return {"revision": manifest["sha"], "verified_counts": dict(counts), "eligible_by_repository_filter": routes,
            "issues": issues, "runtime_loaded": "unverified"}


def declared_tests(manifest):
    """Local test declarations only. Never attribute their outcomes to the published revision."""
    local = rulesctl.load_metadata()
    covered, missing = 0, []
    for item in manifest["rules"]:
        if item["state"] == "deprecated":
            continue
        rule = local.get(item["id"], {})
        expected = {test.get("expect") for test in rule.get("tests", [])
                    if any(test.get(k) for k in rulesctl.RUNNABLE_TEST_KEYS[item["engine"]])}
        if ({"match", "no_match"} <= expected and rule.get("engine") == item["engine"]
                and rule.get("rule_id") == item["rule_id"] and collector_id(rule) == collector_id(item)):
            covered += 1
        else:
            missing.append(item["id"])
    return {"positive_and_negative_declared": covered, "missing_or_changed": missing}


def audit(runner, *, hosts=False):
    revision = runner.rules_release()
    s3 = runner.aws.client("s3")

    def read(path):
        with s3.get_object(Bucket=runner.rules_bucket, Key=f"releases/{revision}/{path}")["Body"] as stream:
            return stream.read()

    manifest, xml, network = release(read, revision)
    groups = manager_groups()
    report = compare(manifest, xml, network, groups)
    report["local_fixtures"] = declared_tests(manifest)
    if hosts:
        from evaluation.monitoring import routing_probe
        from evaluation.monitoring.posture import _run
        from evaluation.monitoring.session_refresh import session

        (sensor, manager), _ = session(running=True)
        hashes = {f["path"]: f["sha256"] for f in manifest["files"]}
        host = _run(runner, manager, f"manager_route({hashes[XML]!r}, {sorted(groups)!r})", routing_probe)
        net = _run(runner, sensor, f"sensor_route({hashes[NETWORK]!r})", routing_probe)
        report["hosts"] = {"manager": host, "sensor": net}
        if not all(host.values()) or not net["rules_match"]:
            report["issues"].append("host_mismatch")
        if not net["engine_totals"] or any(e["rules_failed"] != 0 for e in net["engine_totals"]):
            report["issues"].append("engine_stats")
    events = runner.aws.client("events")
    ingest = runner.aws.client("lambda").get_function_configuration(
        FunctionName=runner.prefix + "-ingest")["FunctionArn"]
    routes = {}
    for source in ("wazuh", "guardduty"):
        name = runner.prefix + "-" + source
        rule = events.describe_rule(Name=name)
        targets = events.list_targets_by_rule(Rule=name)
        observed = any(t["Arn"] == ingest for t in targets["Targets"])
        routes[source] = {"state": rule["State"], "ingest_target": observed,
                          "pattern": json.loads(rule["EventPattern"])}
        spec = routes[source]["pattern"]
        identity = {"wazuh": ("siemsoar.wazuh", "Wazuh Alert"), "guardduty": ("aws.guardduty", "GuardDuty Finding")}
        sender, event_type = identity[source]
        if (not observed or rule["State"] != "ENABLED" or spec.get("source") != [sender]
                or spec.get("detail-type") != [event_type]):
            report["issues"].append(name)
    if runner.rules_release() != revision:
        raise ValueError("release changed during observation")
    report.update(eventbridge=routes, checked_at=datetime.now(UTC).isoformat())
    return report


if __name__ == "__main__":
    from simulation.runner import Runner

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--hosts", action="store_true", help="also inspect the two hosts in a timed lab session")
    args = parser.parse_args()
    result = audit(Runner(), hosts=args.hosts)
    with args.out.open("x", encoding="utf8", newline="\n") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    raise SystemExit(2 if result["issues"] else 0)
