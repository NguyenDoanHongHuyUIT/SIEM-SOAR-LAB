"""Recorded asset context, source/audit clocks and evidence-backed review queues."""
from collections import Counter, defaultdict
from datetime import UTC, datetime

from siemsoar.decision.approval import reviewed
from siemsoar.decision.policy import policy

from evaluation.evidence.provenance import lineage


def asset(case):
    info = case.get("enrichment") or {}
    criticality = info.get("criticality")
    entity = (case.get("origin") or {}).get("entity") or {}
    observations = []
    for check in (case.get("decision_trace") or {}).get("checks") or []:
        obs = check.get("observation") or {}
        if obs.get("source") and obs.get("path"):
            observations.append({"field": check.get("field"), "source": obs["source"], "path": obs["path"],
                                 "observed_at": obs.get("observed_at"), "actual": check.get("actual")})
    return {"basis": "recorded_only", "case_id": case["case_id"],
            "asset_snapshot": (case.get("decision_trace") or {}).get("asset_snapshot"),
            "entity_hash": entity.get("entity_hash") if entity.get("state") == "resolved" else None,
            "kind": entity.get("kind") if entity.get("state") == "resolved" else None,
            "criticality": criticality if criticality in policy()["ocsf"]["asset_criticality"] else "Unknown",
            "owner_recorded": bool(info.get("owner")), "observations": observations}


def timeline(cases):
    dated, undated = [], []
    for case in cases:
        def add(clock, timestamp, fields, cid=case["case_id"]):
            row = {"case_id": cid, "clock": clock, "original_time": timestamp, **fields}
            try:
                dt = datetime.fromisoformat(timestamp)
                if dt.utcoffset() is None:
                    raise ValueError
                row["utc"] = dt.astimezone(UTC).isoformat(timespec="microseconds")
                dated.append(row)
            except (ValueError, TypeError, OverflowError):
                undated.append(row)

        links = lineage(case)["links"]
        for link in links:
            add("source", link["event_time"], {k: link[k] for k in ("source", "rule_id", "delivery_hash")})
        merged = iter(links[1:])
        for event in case.get("audit") or []:
            action = event.get("action")
            link = links[0] if action == "case_created" else next(merged) if action == "alert_deduplicated" else {}
            add("audit", event.get("ts"), {"action": action, "delivery_hash": link.get("delivery_hash")})
    dated.sort(key=lambda row: (row["utc"], row["case_id"]))
    return {"events": dated, "undated": undated}


def feedback(cases):
    rows = []
    for case in cases:
        if not (case.get("verdict") == "false_positive" or case.get("status") == "DISMISSED"):
            continue
        events = [a for a in case.get("audit") or [] if a.get("action") in
                  {"decision:restore:restore_fp", "decision:approval:dismiss"}]
        reason = case.get("fp_reason")
        if (not reviewed(case) or case.get("sample") is not False or case.get("dry_run") is not False
                or (case.get("origin") or {}).get("run_id_conflict") or lineage(case)["state"] == "conflict"):
            state = "excluded_or_unknown"
        elif case.get("verdict") != "false_positive":
            state = "dismissal_only"
        elif len(events) != 1 or not str(events[0].get("actor", "")).startswith(("cli:", "slack:")):
            state = "unconfirmed_review"
        elif not isinstance(reason, str) or not reason.strip():
            state = "missing_reason"
        elif (events[0].get("detail") or {}).get("reason") != reason:
            state = "reason_conflict"
        else:
            state = "documented_review"
        rows.append({"case_id": case["case_id"], "source": case.get("source"), "rule_id": case.get("rule_id"),
                     "revision": (case.get("origin") or {}).get("rule_revision"), "state": state,
                     "reason": reason if state == "documented_review" else None})
    groups = defaultdict(list)
    for row in rows:
        if row["state"] == "documented_review" and row["source"] and row["rule_id"] and row["revision"]:
            groups[row["source"], str(row["rule_id"]), row["revision"]].append(row["case_id"])
    return {"counts": Counter(r["state"] for r in rows), "rows": rows,
            "documented_by_revision": [{"source": k[0], "rule_id": k[1], "revision": k[2],
                                        "case_ids": sorted(set(ids))} for k, ids in sorted(groups.items())]}
