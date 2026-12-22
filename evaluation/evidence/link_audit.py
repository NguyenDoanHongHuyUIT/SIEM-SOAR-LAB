"""Compare recorded cross-source history with independently replayed opening deliveries."""
from collections import Counter, defaultdict
from datetime import timedelta

from siemsoar.analysis import triage

from evaluation.evidence.correlation import _instant, correlate


def audit_links(cases, notifications, verify):
    if not callable(verify):
        raise ValueError("S3 replay required")
    report = {"scope": "eligible_cross_source_openings", "notifications": len(notifications),
              "anchor_states": Counter(), "link_states": Counter(), "links": []}
    if not notifications:
        return {**report, "state": "no_eligible_notifications"}
    # Keep global duplicate detection, but fetch only raw objects for relevant entities.
    subjects = {c["origin"]["entity"]["entity_hash"] for c in notifications}

    def scoped_reader(origin, timestamp):
        if origin["entity"]["entity_hash"] not in subjects:
            return "different_entity"
        return verify(origin, timestamp)

    replay = correlate(cases, verify=scoped_reader, include_singletons=True)
    counts = Counter(c["case_id"] for c in cases)
    eligible = {c["case_id"]: c for c in cases if counts[c["case_id"]] == 1 and triage.quality(c) == "eligible"}
    groups = defaultdict(dict)
    for group in replay["groups"]:
        for row in group["timeline"]:
            if row["opening"] and row["case_id"] in eligible:
                groups[group["entity_hash"]][row["case_id"]] = row
    rejected = {r["case_id"]: r["reason"] for r in replay["excluded"] if r["opening"]}

    for case in sorted(notifications, key=lambda c: c["case_id"]):
        cid = case["case_id"]
        group = groups[case["origin"]["entity"]["entity_hash"]]
        anchor = group.get(cid)
        if not anchor:
            report["anchor_states"][rejected.get(cid, "unverified_anchor")] += 1
            continue
        snapshot = case["decision_trace"]["triage"]
        end = _instant(anchor["event_time"])
        start = end - timedelta(minutes=triage.RULE["lookback_minutes"])
        window = snapshot.get("window") or {}
        if window != {"start": start.isoformat(), "end": end.isoformat()}:
            report["anchor_states"]["window_mismatch"] += 1
            continue
        history = snapshot["history"]
        report["anchor_states"][history["state"]] += 1
        expected = {key: row for key, row in group.items()
                    if row["source"] != anchor["source"] and start <= _instant(row["event_time"]) <= end
                    and _instant(eligible[key]["created_at"]) <= _instant(case["created_at"])}
        recorded = defaultdict(list)
        for row in history["rows"]:
            if row["source"] != anchor["source"] or row.get("case_id") in expected:
                recorded[row.get("case_id")].append(row)
        for key in sorted(expected.keys() | recorded.keys(), key=str):
            prior = expected.get(key)
            rows = recorded[key]
            link = {"case_id": cid, "prior_case_id": key, "history_state": history["state"],
                    "anchor_sha256": anchor["evidence_sha256"]}
            if prior:
                peer = "unavailable"
                if anchor.get("peer_hash") and prior.get("peer_hash"):
                    peer = "same" if anchor["peer_hash"] == prior["peer_hash"] else "different"
                link.update(prior_sha256=prior["evidence_sha256"], peer_comparison=peer,
                            sources=[prior["source"], anchor["source"]],
                            gap_microseconds=(end - _instant(prior["event_time"])) // timedelta(microseconds=1))
            if len(rows) > 1:
                state = "duplicate_record"
            elif not prior:
                if key in rejected or key not in eligible:
                    state = "unverified_prior"
                    link["reason"] = rejected.get(key, "missing_or_ineligible")
                else:
                    state = "outside_scope"
            elif not rows:
                state = "not_recorded"
            else:
                row = rows[0]
                match = (row.get("source") == prior["source"] and row.get("rule_id") == prior["rule_id"]
                         and row.get("event_time") == eligible[key]["event_time"]
                         and row.get("same_peer") is (peer == "same") and row.get("same_rule") is False)
                state = "match" if match else "record_mismatch"
            report["link_states"][state] += 1
            report["links"].append({**link, "state": state})
    report["state"] = "completed" if report["links"] else "no_comparable_links"
    return report
