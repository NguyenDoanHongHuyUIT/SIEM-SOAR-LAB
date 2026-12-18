"""Offline replay of one pinned Sigma detection on Wazuh Sysmon JSONL. No alert publication."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.request import urlopen

import yaml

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


def match(row, detection):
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
    by_path, by_name = detection["selection_img"]
    path_ok = image and any(image.casefold().endswith(t.casefold()) for t in by_path["Image|endswith"])
    name_ok = original and original.casefold() in [t.casefold() for t in by_name["OriginalFileName"]]
    tokens = detection["selection_cli"]["CommandLine|contains|all"]
    if command and not all(t.casefold() in command.casefold() for t in tokens):
        return "no_match"
    if not path_ok and not name_ok:
        return "no_match" if image and original else "insufficient_fields"
    return "match" if command else "insufficient_fields"


def replay(lines, rule):
    rows, counts = [], Counter()
    for number, raw in enumerate(lines, 1):
        try:
            state = match(json.loads(raw), rule["detection"])
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
            state = "invalid_record"
        counts[state] += 1
        rows.append({"line": number, "sha256": hashlib.sha256(raw).hexdigest(), "state": state})
    return {"source": URL, "sha256": DIGEST, "rule_id": rule["id"], "title": rule["title"],
            "status": rule["status"], "falsepositives": rule["falsepositives"], "mode": "offline_shadow",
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
    rule = load(args.rule.read_bytes())
    if args.events and args.out:
        with args.events.open("rb") as stream:
            result = replay(stream, rule)
        with args.out.open("x", encoding="utf8") as stream:
            json.dump(result, stream, indent=2)
        print(json.dumps(result["counts"]))
    elif args.events or args.out:
        ap.error("--events and --out must be provided together")
    else:
        print(rule["id"], rule["status"], DIGEST)


if __name__ == "__main__":
    main()
