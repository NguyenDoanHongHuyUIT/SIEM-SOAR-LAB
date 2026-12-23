"""Manager-side read-only projection. Return counts and bounded citations, never journal text."""
import gzip
import hashlib
import json
import re
import xml.etree.ElementTree as ET
import zlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

ZONE = timezone.utc  # noqa: UP017 - Ubuntu 22.04 uses Python 3.10
ROOT = Path("/var/ossec")
READ_BYTES = 64 * 1024 * 1024
MAX_GROUPS = 48  # keep the SSM response below the stdout cap


def definitions(folder):
    counts = Counter()
    skipped = 0
    files = list(folder.glob("*.xml"))
    for path in files:
        try:
            text = path.read_text(encoding="utf8")
            root = ET.fromstring("<root>" + text + "</root>")  # noqa: S314 - installed Wazuh rules only
            counts.update(item.get("id") for item in root.findall(".//rule"))
        except (OSError, ET.ParseError, ValueError):
            skipped += 1
    return counts, skipped, len(files)


def route(row, managed, native):
    rule = row["rule"]
    rid = str(rule["id"])
    groups = rule["groups"]
    if not isinstance(groups, list) or any(not isinstance(g, str) for g in groups):
        return "invalid_groups"
    tags = sorted(g for g in groups if g.startswith(("siemsoar_", "resp_")))
    if rid not in managed:
        if tags or "suricata" in groups or (row.get("data") or {}).get("event_type") == "alert":
            return "unverified_mapping"
        return "installed_wazuh_id" if rid in native else "unknown_origin"
    expected = managed[rid]
    if tags != expected["tags"]:
        revisions = [tag for tag in tags if tag.startswith("siemsoar_rev_")]
        if (len(revisions) == 1 and re.fullmatch("siemsoar_rev_[0-9a-f]{40}", revisions[0])
                and revisions[0] not in expected["tags"]):
            return "other_revision"
        return "revision_or_group_mismatch"
    if expected["sid"] is not None:
        sid = row.get("data", {}).get("alert", {}).get("signature_id")
        if "suricata" not in groups or str(sid) != str(expected["sid"]):
            return "signature_mismatch"
    elif "suricata" in groups or (row.get("data") or {}).get("event_type") == "alert":
        return "unverified_mapping"
    return expected["route"]


def project(lines, sensor, start, end, managed, native):
    counts, rejected = Counter(), Counter()
    deliveries = {}
    for raw in lines:
        try:
            raw = raw.rstrip(b"\r\n")
            row = json.loads(raw)
            if row.get("agent", {}).get("name") != sensor:
                continue
            stamp = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", row["timestamp"].replace("Z", "+00:00")))
            if stamp.utcoffset() is None:
                raise ValueError
            stamp = stamp.timestamp()
            if not start <= stamp < end:
                continue
            counts["sensor_rows"] += 1
            key = row.get("id")
            if not isinstance(key, str) or not key.strip():
                rejected["missing_delivery_id"] += 1
                continue
            digest = hashlib.sha256(raw).hexdigest()
            if key in deliveries:
                previous = deliveries[key]
                if previous[0] != digest:
                    previous[1] = "conflict"
                previous[2] += 1
                continue
            entry = [digest, "invalid_projection", 1, None, stamp]
            deliveries[key] = entry
            rid = str(row["rule"]["id"])
            if not re.fullmatch("[0-9]{1,10}", rid):
                continue
            entry[3] = rid
            entry[1] = route(row, managed, native)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            counts["malformed_records"] += 1
    grouped, older = {}, Counter()
    counts["distinct_delivery_ids"] = len(deliveries)
    for digest, state, copies, rid, stamp in deliveries.values():
        if state == "conflict":
            rejected["conflicting_rows"] += copies
            counts["conflicting_ids"] += 1
            continue
        counts["identical_repeats"] += copies - 1
        if state not in ("installed_wazuh_id", "shadow_wazuh", "shadow_suricata", "forwarding_group"):
            if state == "other_revision":
                older[rid] += 1
            rejected[state] += 1
            continue
        group = grouped.setdefault((state, rid), {"route": state, "rule_id": rid, "unique": 0})
        group["unique"] += 1
        if (stamp, digest) > (group.get("last_epoch", -1), group.get("last_line_sha256", "")):
            group.update(last_epoch=stamp, last_line_sha256=digest)
    rows = sorted(grouped.values(), key=lambda g: (-g["unique"], g["rule_id"]))
    totals = Counter()
    for group in rows:
        totals[group["route"]] += group["unique"]
    return {"other_revision_by_rule": dict(older), "counts": dict(counts), "excluded": dict(rejected), "totals": dict(totals),
            "groups": rows[:MAX_GROUPS], "omitted_groups": max(0, len(rows) - MAX_GROUPS)}


def retained(start, end, coverage):
    base = ROOT / "logs/alerts"
    date = datetime.fromtimestamp(start, ZONE).date()
    today = datetime.now(ZONE).date()
    while date <= datetime.fromtimestamp(end, ZONE).date():
        name = date.isoformat()
        live = date == today
        path = base / "alerts.json" if live else base / date.strftime("%Y/%b/ossec-alerts-%d.json")
        if not live and not path.is_file():
            path = path.with_suffix(".json.gz")
        try:
            with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as stream:
                consumed = 0
                coverage[name] = "read"
                while line := stream.readline(READ_BYTES - consumed + 1):
                    consumed += len(line)
                    if consumed > READ_BYTES:
                        coverage[name] = "prefix_only"
                        break
                    yield line
        except FileNotFoundError:
            coverage[name] = "missing"
        except (OSError, EOFError, zlib.error):
            coverage[name] = "unreadable"
        date += timedelta(days=1)


def observe(sensor, start, end, managed, expected):
    rules = ROOT / "etc/rules"
    if hashlib.sha256((rules / "siemsoar_rules.xml").read_bytes()).hexdigest() != expected:
        raise ValueError("installed managed rules differ")
    vendor, skipped, files = definitions(ROOT / "ruleset/rules")
    local, bad, local_files = definitions(rules)
    native = {rid for rid, n in vendor.items() if n == 1 and rid not in local} if not bad and local_files else set()
    coverage = {}
    result = project(retained(start, end, coverage), sensor, start, end, managed, native)
    result.update(files=coverage, vendor_files=files, unparsed_vendor=skipped, unparsed_local=bad)
    return result
