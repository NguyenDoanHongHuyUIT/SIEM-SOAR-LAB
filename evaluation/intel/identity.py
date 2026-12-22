"""Advisory identity observations from projected S3 alerts. No login or authorization verdict."""
import re
from collections import Counter
from datetime import timedelta

from siemsoar.analysis import triage
from siemsoar.detection.entities import fingerprint
from siemsoar.detection.schema import dig

from evaluation.evidence.correlation import evidence_reader


def _number(value):
    if type(value) not in (int, str) or not re.fullmatch(r"0|[1-9][0-9]{0,9}", str(value)):
        return None
    return str(value) if int(value) < 4294967295 else None


def _project(origin, raw):
    subject = origin["entity"]["entity_hash"]
    data = {"actor_state": "unavailable", "paths": []}
    if origin["source"] == "guardduty" and origin["entity"]["kind"] == "iam_access_key":
        principal = dig(raw, "resource.accessKeyDetails.principalId")
        if (dig(raw, "resource.accessKeyDetails.userType") == "IAMUser"
                and isinstance(principal, str) and re.fullmatch("AIDA[A-Z0-9]{17}", principal)
                and re.fullmatch("[0-9]{12}", str(raw.get("accountId")))):
            data.update(actor_state="iam_principal", actor_hash=fingerprint("principal", raw["accountId"], principal),
                        paths=["accountId", "resource.accessKeyDetails.principalId", "resource.accessKeyDetails.userType"])
        return data
    if origin["source"] != "wazuh":
        return data
    target = dig(raw, "data.dstuser")
    if isinstance(target, str) and target.strip():
        data["destination_user_hash"] = fingerprint("dstuser", subject, target)
        data["paths"].append("data.dstuser")
    groups = set(dig(raw, "rule.groups") or [])
    labels = sorted(groups.intersection({"authentication_success", "authentication_failed", "authentication_failures"}))
    if labels:
        data["authentication_groups"] = labels
        data["paths"].append("rule.groups")
    if dig(raw, "decoder.name") not in ("auditd", "auditd-user_and_cred", "auditd-syscall"):
        return data
    data["paths"].append("decoder.name")
    uid = _number(dig(raw, "data.audit.auid"))
    session = _number(dig(raw, "data.audit.session"))
    if uid is not None:
        data.update(actor_state="audit_login_uid", actor_hash=fingerprint("audit_login_uid", subject, uid))
        data["paths"].append("data.audit.auid")
        agent = dig(raw, "agent.id")
        if session is not None and isinstance(agent, str) and re.fullmatch("[0-9]+", agent):
            data["session_hash"] = fingerprint("audit_session", subject, agent, uid, session)
            data["paths"].extend(["agent.id", "data.audit.session"])
    if dig(raw, "data.audit.type") == "USER_LOGIN":
        data["audit_type"] = "USER_LOGIN"
        data["paths"].append("data.audit.type")
    return data


class IdentityReplay:
    """Retain only the projected fields from the same read that verifies each delivery."""

    def __init__(self, client, bucket):
        self.client = client
        self.bucket = bucket
        self.observations = {}

    def __call__(self, origin, time):
        def observe(raw):
            self.observations[origin["evidence"]["sha256"], origin["entity"]["entity_hash"]] = _project(origin, raw)

        return evidence_reader(self.client, self.bucket, on_verified=observe)(origin, time)


def _cloudtrail(case, actor):
    trace = case.get("decision_trace") or {}
    snapshot = trace.get("triage") or {}
    audits = [(a.get("detail") or {}).get("trace") for a in case.get("audit") or [] if a.get("action") == "enriched"]
    if (audits != [trace] or triage.replay(snapshot, case["source"]) != "match"
            or snapshot.get("input_quality") != "eligible"):
        return {"state": "unverified_snapshot"}
    trail = snapshot["cloudtrail"]
    if trail["state"] not in ("read", "partial"):
        return {"state": trail["state"]}
    matches = []
    try:
        end = triage._time(case["event_time"])
        start = end - timedelta(minutes=triage.RULE["lookback_minutes"])
        if snapshot["window"] != {"start": start.isoformat(), "end": end.isoformat()}:
            return {"state": "invalid_window"}
        for row in trail["rows"]:
            if (row.get("actor_type") == "IAMUser" and row.get("actor_hash") == actor
                    and start <= triage._time(row["event_time"]) <= end):
                matches.append(row["event_id"])
    except triage.ERRORS:
        return {"state": "invalid_snapshot"}
    return {"state": trail["state"], "matching_event_ids": matches}


def identity_context(cases, focus, group, verify, gap):
    result = {"state": "unverified", "authorization": "unknown", "necessity": "unassessed", "observations": []}
    if not group or not isinstance(verify, IdentityReplay):
        return result
    if group.get("run_hash") or any(c.get("run_id") or c.get("dry_run") is True for c in cases):
        return {**result, "state": "excluded_mode"}
    by_id = {c["case_id"]: c for c in cases}
    anchor = None
    for entry in group["timeline"]:
        data = verify.observations[entry["evidence_sha256"], group["entity_hash"]]
        row = {**data, **{k: entry[k] for k in ("case_id", "source", "opening", "event_time", "delivery_hash",
                                                 "evidence_sha256")}}
        if row["opening"] and row["case_id"] == focus:
            anchor = row
            if row["actor_state"] == "iam_principal":
                row["recorded_cloudtrail"] = _cloudtrail(by_id[focus], row["actor_hash"])
        result["observations"].append(row)
    result["state"] = "replayed"
    if anchor and gap is not None and anchor.get("session_hash"):
        prior = []
        for row in result["observations"]:
            if (row.get("session_hash") != anchor["session_hash"]
                    or row.get("audit_type") != "USER_LOGIN" or row.get("authentication_groups") != ["authentication_success"]):
                continue
            delay = triage._time(anchor["event_time"]) - triage._time(row["event_time"])
            if 0 < delay // timedelta(microseconds=1) <= gap * 1_000_000:
                prior.append(row["delivery_hash"])
        result["prior_login_candidates"] = {"max_gap_seconds": gap, "delivery_hashes": prior}
    return result


def coverage(cases, replay, verified, reader):
    """Count eligible deliveries once, omitting all identifiers from the summary."""
    by_id = {case["case_id"]: case for case in cases}
    counts, excluded = {}, Counter(replay["excluded_counts"])
    for group in replay["groups"]:
        for row in group["timeline"]:
            case = by_id[row["case_id"]]
            if row["delivery_hash"] not in verified:
                excluded["unverified_delivery"] += 1
                continue
            if group.get("run_hash") or case.get("run_id") or case.get("dry_run") is not False:
                excluded["trial_dry_run_or_unknown_mode"] += 1
                continue
            data = reader.observations[row["evidence_sha256"], group["entity_hash"]]
            totals = counts.setdefault(row["source"], Counter())
            totals["deliveries"] += 1
            totals[data["actor_state"]] += 1
            totals["destination_user"] += int("destination_user_hash" in data)
            totals["audit_session"] += int("session_hash" in data)
            totals["authentication_group"] += int(bool(data.get("authentication_groups")))
    return {"examined": replay["alerts_examined"], "excluded": excluded, "by_source": counts}
