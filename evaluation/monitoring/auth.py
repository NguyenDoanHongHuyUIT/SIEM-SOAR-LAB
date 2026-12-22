"""Read-only SSH, sudo and audit collection health for the running lab sensor."""
import argparse
import json
import secrets
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from evaluation.metrics.statistics import summary
from evaluation.monitoring import auth_probe
from evaluation.monitoring.posture import _run
from simulation.runner import INSTANCE_RE, Runner


def _receipts(cases, host, salt):
    ids = Counter()
    for case in cases:
        records = [case] + [e.get("detail") or {} for e in case.get("audit") or [] if e.get("action") == "alert_deduplicated"]
        for record in records:
            origin = record.get("origin") or {}
            if (case.get("resource_id") == host and origin.get("source") == "wazuh"
                    and isinstance(origin.get("delivery_id"), str) and origin["delivery_id"]):
                ids[auth_probe._tag(salt, origin["delivery_id"])] += 1
    return ids


def compare(sensor, manager, receipts):
    """Only exact log lines or audit serial/time pairs. Silence is not proof of loss."""
    if sensor.get("truncated") or manager.get("truncated"):
        return {"state": "row_limit_exceeded"}
    source = defaultdict(list)
    for kind, key, stamp in sensor["rows"]:
        source[key].append((kind, stamp))
    events = defaultdict(list)
    route, delays, linked = Counter(), [], defaultdict(Counter)
    for key, stamp, eligible, delivery in manager["rows"]:
        events[key].append(stamp)
        if eligible:
            route[{0: "no_receipt_observed", 1: "one_receipt"}.get(receipts[delivery], "multiple_receipts")] += 1
        else:
            route["outside_forwarding_groups"] += 1
    for key, items in source.items():
        kind, stamp = items[0]
        if len(items) != 1 or len(events[key]) > 1:
            linked[kind]["ambiguous"] += len(items)
        elif not events[key]:
            linked[kind]["no_matching_alert"] += 1
        else:
            linked[kind]["matched"] += 1
            delta = events[key][0] - stamp
            if delta < 0:
                linked[kind]["negative_timestamp_delta"] += 1
            else:
                delays.append(delta)
    return {"sensor_to_manager": dict(linked), "manager_to_case": route,
            "nonnegative_timestamp_delta_seconds": summary(delays)}


def _read(runner, node, expression):
    before = time.time()
    result = _run(runner, node, expression, auth_probe)
    after = time.time()
    remote = result["clock"].pop("epoch")
    result["clock"]["offset_bounds_seconds"] = [round(remote - after, 3), round(remote - before, 3)]
    return result


def collect(minutes, *, guard=None):
    if type(minutes) is not int or not 1 <= minutes <= 1440:
        raise ValueError("use 1 to 1440 minutes")
    runner = Runner()
    host = runner.instance("suricata-sensor")
    manager = runner.instance("wazuh-manager")
    if not INSTANCE_RE.fullmatch(host):
        raise ValueError("invalid sensor")
    if guard:
        guard(host, manager)
    end = datetime.now(UTC)
    start = max(end.timestamp() - minutes * 60, end.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
    salt = secrets.token_hex(16)
    sensor = _read(runner, host, f"sensor({start}, {end.timestamp()}, {salt!r})")
    if sensor["start"] >= end.timestamp():
        raise ValueError("sensor boot later than observation window")
    alerts = _read(runner, manager, f"manager({host!r}, {sensor['start']}, {end.timestamp()}, {salt!r})")
    cases = []
    if not (sensor["truncated"] or alerts["truncated"]) and any(row[2] for row in alerts["rows"]):
        cases = runner.store.cases_for_resource(host)
        for case in cases:
            case["audit"] = runner.store.list_audit(case["case_id"])
    links = compare(sensor, alerts, _receipts(cases, host, salt))
    partial = any(part["truncated"] or set(part["files"].values()) - {"current_file", "current_boot"}
                  for part in (sensor, alerts))
    partial = partial or sensor["collector"] is None or not sensor["kernel"]
    partial = partial or bool(sensor["journal_issues"].get("invalid_record")
                              or alerts["counts"].get("unsupported_journal_format"))
    for part in (sensor, alerts):
        del part["rows"]
    return {"start": datetime.fromtimestamp(sensor.pop("start"), UTC).isoformat(), "end_exclusive": end.isoformat(),
            "partial": partial or bool(alerts["counts"].get("invalid_alert")), "sensor": sensor, "manager": alerts,
            "links": links, "loss_attribution": "unassessed", "authorization": "unknown"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    report = collect(args.minutes)
    with args.out.open("x", encoding="utf8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
