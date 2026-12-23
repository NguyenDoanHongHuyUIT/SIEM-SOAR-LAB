"""Synthetic citation ranking test. No AWS calls unless explicitly requested."""
import argparse
import hashlib
import json
from datetime import UTC, datetime, timedelta

from evaluation import ROOT
from evaluation.evidence.brief_summary import prioritize
from evaluation.intel.bedrock_brief import select


def scenario(layout):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    timeline = [{"source": "wazuh", "event_time": start.isoformat()}]
    links = []
    for n, code in enumerate(layout, 1):
        timeline.append({"source": "wazuh" if code == "A" else "suricata",
                         "event_time": (start + timedelta(seconds=n)).isoformat()})
        extra = {"P": ["same_peer"], "A": ["same_audit_tuple"], "r": []}[code]
        links.append({"from": 0, "to": n, "basis": ["same_resource", *extra]})
    for i, (row, role) in enumerate(zip(timeline, "*" + layout, strict=True)):
        row.update(verified=True, delivery_hash=str(i), resource="fixture",
                   peer_hash="peer" if role in "*P" else None, session_hash="tuple" if role in "*A" else None)
    return {"state": "verified", "anchor": 0, "gap_seconds": 60, "timeline": timeline, "links": links}


def run(selector=None):
    protocol = (ROOT / "lab/brief-protocol.json").read_bytes()
    cases = json.loads(protocol)["ranking"]["orders"]
    rows = []
    for case in cases:
        brief = scenario(case["layout"])
        gold = set(case["expected"])
        row = {"layout": case["layout"], "expected": len(gold), "chronological": len(gold & {1, 2, 3}),
               "additional_evidence": len(gold & {i + 1 for i in prioritize(brief["links"])})}
        if selector:
            answer = selector(brief)
            row["response"] = answer
            row["model"] = len({f"/analyst/links/{n-1}" for n in gold}.intersection(answer["citations"]))
        rows.append(row)
    totals = {key: sum(r[key] for r in rows) for key in rows[0] if key not in {"layout", "response"}}
    return {"scope": "synthetic_order_test", "protocol_sha256": hashlib.sha256(protocol).hexdigest(),
            "totals": totals, "trials": rows, "investigation_time_saved": None, "field_accuracy": None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bedrock", action="store_true", help="four paid API requests with synthetic metadata")
    args = parser.parse_args()
    result = run(select if args.bedrock else None)
    print(json.dumps(result, indent=2))
    if args.bedrock and any(r["response"]["state"] not in {"selected", "abstained"} for r in result["trials"]):
        raise SystemExit(2)
