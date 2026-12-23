"""Offline comparison of Sigma event windows and external OpenSSH template labels."""
import argparse
import csv
import hashlib
import io
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from datetime import time
from importlib.metadata import version
from ipaddress import ip_address
from pathlib import Path
from urllib.request import urlopen

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parents[1]
PLAN = json.loads((ROOT / "lab/sigma-ssh-plan.json").read_bytes())
REFERENCE = ROOT / "rules/reference/wazuh-4.14.8.json"


def compile_query(invalid, frequency, seconds):
    detection = {"failure": {"message|startswith": "Failed password for "},
                 "invalid": {"message|startswith": "Failed password for invalid user "},
                 "condition": "failure and invalid" if invalid else "failure and not invalid"}
    rules = [{"title": "Password failure subset", "name": "failed", "logsource": {"product": "linux"},
              "detection": detection},
             {"title": "Repeated password failures", "correlation": {
                 "type": "event_count", "rules": ["failed"], "group-by": ["host", "peer"],
                 "timespan": f"{seconds}s", "condition": {"gte": frequency}}}]
    query, = sqliteBackend(timestamp_format="unix").convert(SigmaCollection.from_dicts(rules))
    return query


def parse(data):
    if hashlib.sha256(data).hexdigest() != PLAN["sha256"]:
        raise ValueError("unreviewed dataset")
    labels, rows, excluded, dates = {}, [], Counter(), set()
    for rec in csv.DictReader(io.StringIO(data.decode(), newline="")):
        key = int(rec["LineId"])
        if key in labels:
            raise ValueError("duplicate line")
        labels[key] = rec["EventId"]
        dates.add((rec["Date"], rec["Day"]))
        msg = rec["Content"]
        try:
            peer = str(ip_address(msg.rsplit(" from ", 1)[1].split()[0]))
            clock = time.fromisoformat(rec["Time"])
            if not rec["Component"].strip():
                raise ValueError
        except (IndexError, ValueError):
            excluded[labels[key]] += 1
            continue
        rows.append((key, clock.hour * 3600 + clock.minute * 60 + clock.second, rec["Component"], peer, msg))
    if len(dates) != 1:
        raise ValueError("requires one calendar day")
    return labels, rows, excluded


def compare(rows, labels, label, frequency, seconds):
    query = compile_query(label == "E10", frequency, seconds)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, timestamp INTEGER, host TEXT, peer TEXT, message TEXT)")
        # The backend case-folds group keys. Encode host bytes to keep distinct names distinct.
        db.executemany("INSERT INTO logs VALUES (?,?,?,?,?)",
                       ((i, t, host.encode().hex(), peer, msg) for i, t, host, peer, msg in rows))
        db.execute("PRAGMA query_only=ON")
        actual = Counter()
        db.row_factory = sqlite3.Row
        for alert in db.execute(query):
            keys = json.loads(alert["group_keys"])
            members = tuple(sorted(int(x.removeprefix("0:")) for x in json.loads(alert["event_ids"])))
            if len(members) != alert["event_count"] or len(set(members)) != len(members):
                raise ValueError("invalid event references")
            actual[bytes.fromhex(keys["host"]).decode(), keys["peer"], alert["occurrence_time"], members] += 1

    # Independent membership check using only external template IDs, not Sigma predicates.
    groups = defaultdict(list)
    for key, stamp, host, peer, _ in rows:
        if labels[key] == label:
            groups[host, peer].append((stamp, key))
    expected = Counter()
    for (host, peer), items in groups.items():
        for end in {t for t, _ in items}:
            members = tuple(sorted(k for t, k in items if end - seconds <= t <= end))
            if len(members) >= frequency:
                expected[host, peer, end, members] += 1
    seen = {k for *_, ids in actual for k in ids}
    return {"frequency": frequency, "seconds": seconds, "label_rows": sum(v == label for v in labels.values()),
            "reference_windows": expected.total(), "sigma_windows": actual.total(),
            "missing": (expected - actual).total(), "unexpected": (actual - expected).total(),
            "distinct_lines_in_windows": len(seen), "accepted_password_lines": sum(labels[k] == PLAN["control"] for k in seen),
            "query_sha256": hashlib.sha256(query.encode()).hexdigest()}


def evaluate(data):
    labels, rows, excluded = parse(data)
    rules = json.loads(REFERENCE.read_bytes())["rules"]
    results = {}
    for label, rid in PLAN["labels"].items():
        rule = rules[rid]
        results[rid] = compare(rows, labels, label, rule["frequency"], rule["timeframe"])
    return {"scope": "offline password failure subsets only", "dataset_sha256": PLAN["sha256"],
            "sqlite": sqlite3.sqlite_version, "pysigma": version("pysigma"),
            "backend": version("pysigma-backend-sqlite"), "rows": len(labels), "projected": len(rows),
            "excluded": dict(excluded), "accepted_password_rows": list(labels.values()).count(PLAN["control"]),
            "results": results, "attack_accuracy": "unassessed"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.input:
        content = args.input.read_bytes()
    else:
        with urlopen(PLAN["dataset"], timeout=20) as stream:  # noqa: S310 - pinned HTTPS source
            content = stream.read(2_000_000)
    report = evaluate(content)
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
