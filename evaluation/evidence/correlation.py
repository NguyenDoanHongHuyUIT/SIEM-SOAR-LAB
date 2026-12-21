"""Read-only entity timelines. A shared subject is not an incident verdict."""
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError
from siemsoar.detection import entities
from siemsoar.detection.schema import InvalidEvent, UnsupportedEvent, normalize_detail
from siemsoar.util import from_ddb, to_ddb

from evaluation.evidence.provenance import lineage
from evaluation.evidence.source_check import read_raw


def evidence_reader(client, bucket, *, on_verified=None):
    """Replay the detail from the named version, using the separately recorded EventBridge namespace."""
    def verify(origin, time):
        ref = origin["evidence"]
        if not ref.get("version_id") or ref["version_id"] == "null":
            return "unversioned"
        try:
            if not ref.get("sha256"):
                return "incomplete_reference"
            payload, error = read_raw(client, bucket, ref["key"], ref["version_id"], ref["sha256"])
            if error:
                return error
            alert = normalize_detail(origin["source"], payload)
            subject = entities.resolve(alert, origin.get("envelope_scope") or {})
            if (alert["source"] != origin["source"] or alert["rule_id"] != origin["rule_id"]
                    or alert["event_time"] != time or (alert.get("delivery_id") or alert["source_id"]) != origin["delivery_id"]
                    or from_ddb(to_ddb(subject)) != from_ddb(to_ddb(origin["entity"]))):
                return "projection_mismatch"
            if on_verified:
                on_verified(payload)
        except UnsupportedEvent:
            return "unknown_source"
        except InvalidEvent:
            return "projection_mismatch"
        except (BotoCoreError, ClientError, OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            return "replay_unavailable"
        return None
    return verify


def _reason(case, record, link, chain, counts, verify):
    origin = record.get("origin") or {}
    entity = origin.get("entity") or {}
    if case.get("sample") or entity.get("sample"):
        return "sample"
    if chain["state"] == "conflict" or origin.get("run_id_conflict"):
        return "conflict"
    if entity.get("version") != entities.VERSION:
        return "missing_or_unsupported_identity"
    if entity.get("state") != "resolved":
        return entity.get("state") or "unresolved"
    if (entity.get("sample") is not False or entity.get("kind") not in {"ec2_instance", "iam_access_key"}
            or not re.fullmatch("[0-9a-f]{64}", str(entity.get("entity_hash")))
            or origin.get("source") != link["source"] or origin.get("rule_id") != link["rule_id"]
            or link["source"] not in {"guardduty", "wazuh", "suricata"}):
        return "conflict"
    if not link["delivery_hash"] or counts[link["delivery_hash"]] != 1:
        return "missing_or_duplicate_delivery"
    ref = origin.get("evidence") or {}
    if (ref.get("truncated") or not str(ref.get("key")).startswith("raw/")
            or not re.fullmatch("[0-9a-f]{64}", str(ref.get("sha256")))
            or (record is case and case.get("raw_ref") != ref["key"])):
        return "incomplete_reference"
    if record is case:
        if case.get("sample") is not False or case.get("source") != origin.get("source"):
            return "conflict"
        resource = case.get("resource") or {}
        if not case.get("resource_id") or resource.get("id") != case["resource_id"]:
            return "target_conflict"
        if entity["kind"] == "ec2_instance":
            scope = resource if case["source"] == "guardduty" else (origin.get("envelope_scope") or {})
            expected = entities.fingerprint("ec2_instance", scope.get("account"), scope.get("region"), resource["id"])
        else:
            expected = entities.fingerprint("iam_access_key", resource.get("account"), resource["id"].split("/")[-1])
        if expected != entity["entity_hash"]:
            return "target_conflict"
        marker = entities.fingerprint("run", case["run_id"]) if case.get("run_id") else None
        if marker != entity.get("run_hash"):
            return "run_conflict"
    if verify is not None:
        return verify(origin, link["event_time"])
    return None


def _instant(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("timezone required")
    return timestamp.astimezone(UTC)


def _direct_links(groups, focus, gap):
    """Compare deliveries with the opening alert only. Never infer a chain via a second case."""
    anchors = [(group, row) for group in groups for row in group["timeline"]
               if row["case_id"] == focus and row["opening"]]
    report = {"focus": focus, "max_gap_seconds_inclusive": gap, "links": [], "skipped_counts": Counter()}
    if len(anchors) != 1:
        return {**report, "state": "anchor_unavailable"}
    group, anchor = anchors[0]
    report.update(state="compared", anchor_delivery_hash=anchor["delivery_hash"],
                  anchor_source=anchor["source"], anchor_rule_id=anchor["rule_id"],
                  anchor_evidence_sha256=anchor["evidence_sha256"],
                  entity_hash=group["entity_hash"], run_hash=group["run_hash"])
    base = _instant(anchor["event_time"])
    for row in group["timeline"]:
        if row is anchor:
            continue
        delta = (_instant(row["event_time"]) - base) // timedelta(microseconds=1)
        if row["case_id"] == focus:
            reason = "same_case"
        elif row["source"] == anchor["source"]:
            reason = "same_source"
        elif abs(delta) > gap * 1_000_000:
            reason = "outside_gap"
        else:
            peer = "unavailable"
            if anchor.get("peer_hash") and row.get("peer_hash"):
                peer = "same" if row["peer_hash"] == anchor["peer_hash"] else "different"
            report["links"].append({"case_id": row["case_id"], "delivery_hash": row["delivery_hash"],
                                    "source": row["source"], "opening": row["opening"],
                                    "rule_id": row["rule_id"], "evidence_sha256": row["evidence_sha256"],
                                    "delta_microseconds": delta, "peer_comparison": peer})
            continue
        report["skipped_counts"][reason] += 1
    # Count distinct counterparts. Repeated deliveries from one source are still one source.
    links = report["links"]
    report["linked_case_count"] = len({link["case_id"] for link in links})
    report["linked_sources"] = sorted({link["source"] for link in links})
    report["same_peer_sources"] = sorted({link["source"] for link in links if link["peer_comparison"] == "same"})
    return report


def correlate(cases, *, verify=None, focus=None, since=None, until=None, include_singletons=False,
              max_gap_seconds=None):
    """Group distinct cases on exact identity and run marker. Never transitively join via peers."""
    if max_gap_seconds is not None:
        if not focus or not callable(verify):
            raise ValueError("--max-gap-seconds requires a focus case and --verify-bucket")
        if type(max_gap_seconds) is not int or max_gap_seconds < 0:
            raise ValueError("--max-gap-seconds must be a non-negative integer")
        include_singletons = True
    start = _instant(since) if since else None
    end = _instant(until) if until else None
    if start and end and start >= end:
        raise ValueError("--since must precede --until")
    rows, counts = [], Counter()
    for case in cases:
        chain = lineage(case)
        records = [case] + [a.get("detail") or {} for a in case.get("audit") or []
                            if a.get("action") == "alert_deduplicated"]
        for record, link in zip(records, chain["links"], strict=True):
            counts[link["delivery_hash"]] += 1
            rows.append((case, record, link, chain))
    buckets, excluded, groups = defaultdict(list), [], []
    for case, record, link, chain in rows:
        row = {k: link[k] for k in ("delivery_hash", "source", "rule_id", "event_time")}
        row.update(case_id=case["case_id"], opening=case is record)
        try:
            timestamp = _instant(link["event_time"])
            row["event_time"] = timestamp.isoformat(timespec="microseconds")
        except (ValueError, TypeError, OverflowError):
            reason = "invalid_event_time"
        else:
            if (start and timestamp < start) or (end and timestamp >= end):
                reason = "outside_window"
            else:
                reason = _reason(case, record, link, chain, counts, verify)
        if reason:
            excluded.append({**row, "reason": reason})
            continue
        origin = record["origin"]
        entity = origin["entity"]
        row["evidence_sha256"] = origin["evidence"]["sha256"]
        row.update({k: entity[k] for k in ("scope_paths", "id_path", "endpoint_paths", "peer_paths", "peer_hash")
                    if k in entity})
        buckets[entity["kind"], entity["entity_hash"], entity.get("run_hash")].append(row)

    for (kind, key, run), timeline in buckets.items():
        ids = sorted({r["case_id"] for r in timeline})
        if (len(ids) < 2 and not include_singletons) or (focus and focus not in ids):
            continue
        timeline.sort(key=lambda r: (r["event_time"], r["delivery_hash"]))
        peers = defaultdict(set)
        for r in timeline:
            if r.get("peer_hash"):
                peers[r["peer_hash"]].add(r["source"])
        sources = sorted({r["source"] for r in timeline})
        groups.append({"kind": kind, "entity_hash": key, "run_hash": run, "case_ids": ids, "sources": sources,
                       "shared_peer_hashes": sorted(k for k, v in peers.items() if len(v) > 1),
                       "timeline": timeline})
    groups.sort(key=lambda g: (g["entity_hash"], g["run_hash"] or ""))
    result = {"version": entities.VERSION, "mode": "s3_detail_replay" if verify is not None else "recorded_only",
              "since_inclusive": since, "until_exclusive": until,
              "alerts_examined": len(rows), "excluded_counts": Counter(r["reason"] for r in excluded),
              "excluded": excluded, "groups": groups, "multi_source_groups": sum(len(g["sources"]) > 1 for g in groups)}
    if max_gap_seconds is not None:
        result["direct_comparison"] = _direct_links(groups, focus, max_gap_seconds)
    return result
