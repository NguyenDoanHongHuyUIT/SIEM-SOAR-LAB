"""Direct associations only, from two reads of versioned evidence. No response capabilities."""
from collections import Counter
from datetime import datetime, timedelta

from siemsoar.analysis.explanation import decision_record, verify_evidence

from tools.review_replay import replay


def check_case(case, bucket):
    if case.get("sample") is not False or case.get("dry_run") is not False or case.get("run_id"):
        return "excluded_mode"
    record = decision_record(case, case["audit"])
    if not verify_evidence(record, bucket):
        return "source_or_audit_mismatch"
    if record.get("asset_snapshot_replay") not in ("not_applicable", "match"):
        return "asset_mismatch"
    if record.get("scope_audit_matches") is not True or record.get("scope_consistent") is not True:
        return "missing_scope_or_audit"
    if replay(record) not in {"match", "not_evaluated", "unavailable"}:
        return "review_mismatch"
    return "verified"


def compare(anchor, other, gap):
    """A repeated audit tuple does not establish host boot continuity or a common human actor."""
    if (not anchor.get("resource") or anchor["resource"] != other.get("resource")
            or not anchor.get("delivery_hash") or not other.get("delivery_hash")
            or anchor["delivery_hash"] == other["delivery_hash"]
            or anchor.get("verified") is not True or other.get("verified") is not True):
        return []
    try:
        a, b = (datetime.fromisoformat(item["event_time"]) for item in (anchor, other))
        if a.utcoffset() is None or b.utcoffset() is None or abs(b - a) > timedelta(seconds=gap):
            return []
    except (KeyError, TypeError, ValueError, OverflowError):
        return []
    basis = ["same_resource"]
    for key, name in (("peer_hash", "same_peer"), ("session_hash", "same_audit_tuple")):
        if anchor.get(key) and anchor[key] == other.get(key):
            basis.append(name)
    return basis


def build(dossier, cases, bucket, gap):
    """Only accept an in-memory dossier built by investigate with IdentityReplay in this invocation."""
    group = dossier.get("group") or {}
    identity = dossier["identity_context"]
    result = {"state": "unverified", "authorization": "unknown", "necessity": "unassessed",
              "gap_seconds": gap, "timeline": [], "links": [], "checks": {}}
    if (dossier["mode"] != "s3_detail_replay" or identity["state"] != "replayed" or group.get("run_hash")
            or not group.get("entity_hash") or dossier["excluded"] or dossier["other_context_alerts"]):
        return result
    if type(gap) is not int or gap <= 0:
        raise ValueError("positive comparison window required")
    checks = {c["case_id"]: check_case(c, bucket) for c in cases if c["case_id"] in dossier["case_ids"]}
    result["checks"] = checks
    if set(checks) != set(dossier["case_ids"]) or set(checks.values()) != {"verified"}:
        return result
    rows = group["timeline"]
    keys = Counter(row["delivery_hash"] for row in rows)
    if (not rows or set(keys.values()) != {1} or len(rows) != len(identity["observations"])
            or {r["case_id"] for r in rows if r["opening"]} != set(checks)):
        return result
    entries = []
    for row, actor in zip(rows, identity["observations"], strict=True):
        if any(row[k] != actor[k] for k in ("delivery_hash", "event_time", "evidence_sha256", "case_id", "source")):
            return result
        entries.append({**row, "session_hash": actor.get("session_hash"), "resource": group["entity_hash"], "verified": True})
    anchors = [i for i, r in enumerate(entries) if r["opening"] and r["case_id"] == dossier["focus"]]
    if len(anchors) != 1:
        return result
    base = anchors[0]
    result.update(state="verified", anchor=base)
    for i, item in enumerate(entries):
        fields = ("event_time", "source", "rule_id", "delivery_hash", "evidence_sha256",
                  "resource", "verified", "peer_hash", "session_hash")
        result["timeline"].append({k: item.get(k) for k in fields} | {
            "citation": f"/group/timeline/{i}", "identity": f"/identity_context/observations/{i}"})
        basis = compare(entries[base], item, gap)
        if basis:
            result["links"].append({"from": base, "to": i, "basis": basis})
    return result
