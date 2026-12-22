"""Offline replay of one pinned Sigma detection on Wazuh Sysmon JSONL. No alert publication."""
import argparse
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from importlib.metadata import version
from pathlib import Path
from urllib.request import urlopen

import yaml
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

COMMIT = "9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072"
URL = (f"https://raw.githubusercontent.com/SigmaHQ/sigma/{COMMIT}/rules/windows/process_creation/"
       "proc_creation_win_net_user_add.yml")
DIGEST = "6e9c5d7ef5eaab2ecc8064d6f4176b22d9cd31676ad190ce554414212b7a4206"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def load(content):
    if hashlib.sha256(content).hexdigest() != DIGEST:
        raise ValueError("unreviewed Sigma source")
    rule = yaml.safe_load(content)
    if rule["logsource"] != {"category": "process_creation", "product": "windows"}:
        raise ValueError("unsupported source")
    return rule


def compile_query(rule):
    """Keep the Sigma predicate intact. SELECT preserves NULL where WHERE would discard it."""
    queries = sqliteBackend().convert(SigmaCollection.from_dicts([rule]))
    prefix = "SELECT * FROM logs WHERE "
    if len(queries) != 1 or not queries[0].startswith(prefix):
        raise ValueError("unsupported Sigma query shape")
    # Only pySigma output for the pinned rule is SQL. All log fields are bound parameters.
    return ("WITH logs(Image, OriginalFileName, CommandLine) AS "  # noqa: S608
            "(SELECT ? COLLATE NOCASE, ? COLLATE NOCASE, ? COLLATE NOCASE) "
            f"SELECT ({queries[0][len(prefix):]}) FROM logs")


def match(row, db, query):
    """Three-valued evaluation. Missing telemetry is never a negative control."""
    win = row["data"]["win"]
    system, data = win["system"], win["eventdata"]
    if system["channel"] != CHANNEL or str(system["eventID"]) != "1":
        return "other_source"
    if system.get("providerName") != "Microsoft-Windows-Sysmon":
        return "unknown_provider"
    image, original, command = (data.get(k) for k in ("image", "originalFileName", "commandLine"))
    if any(v is not None and not isinstance(v, str) for v in (image, original, command)):
        return "invalid_fields"
    values = (image or None, original or None, command or None)
    result, = db.execute(query, values).fetchone()
    return {1: "match", 0: "no_match", None: "insufficient_fields"}[result]


def replay(lines, content):
    return {"source": URL, "sha256": DIGEST, **_evaluate(lines, load(content))}


def _evaluate(lines, rule):
    rows, counts = [], Counter()
    query = compile_query(rule)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA query_only = ON")
        db.execute(query, (None, None, None))  # fail even on an empty stream if a field is unsupported
        for number, raw in enumerate(lines, 1):
            try:
                state = match(json.loads(raw), db, query)
            except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
                state = "invalid_record"
            counts[state] += 1
            rows.append({"line": number, "sha256": hashlib.sha256(raw).hexdigest(), "state": state})
    return {"rule_id": rule["id"], "title": rule["title"],
            "status": rule["status"], "falsepositives": rule["falsepositives"], "mode": "offline_shadow",
            "engine": {"pysigma": version("pysigma"), "backend": version("pysigma-backend-sqlite"),
                       "sqlite": sqlite3.sqlite_version, "query_sha256": hashlib.sha256(query.encode()).hexdigest()},
            "counts": counts, "rows": rows}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rule", type=Path, required=True)
    ap.add_argument("--fetch", action="store_true", help="download and verify the pinned source once")
    ap.add_argument("--events", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    if args.fetch:
        with urlopen(URL, timeout=20) as response:
            content = response.read(65536)
        load(content)
        with args.rule.open("xb") as f:
            f.write(content)
    content = args.rule.read_bytes()
    if args.events and args.out:
        with args.events.open("rb") as stream:
            result = replay(stream, content)
        with args.out.open("x", encoding="utf8") as stream:
            json.dump(result, stream, indent=2)
        print(json.dumps(result["counts"]))
    elif args.events or args.out:
        ap.error("--events and --out must be provided together")
    else:
        rule = load(content)
        print(rule["id"], rule["status"], DIGEST)


if __name__ == "__main__":
    main()
