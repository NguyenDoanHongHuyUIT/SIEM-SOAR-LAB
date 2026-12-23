"""Build an analyst-selected local investigation. Never update operational cases."""
import hashlib
import json
from datetime import UTC, datetime

from siemsoar.decision import playbooks
from siemsoar.detection.entities import fingerprint

from evaluation.evidence.case_context import asset
from evaluation.evidence.case_context import timeline as incident_timeline
from evaluation.evidence.correlation import correlate
from evaluation.intel import intel_cache, intelligence
from evaluation.intel.activity_context import activity_context
from evaluation.intel.identity import identity_context


def _intel_links(matches, reports):
    """Keep retrieval time separate from event time. A late observation is not historical proof."""
    links = []
    for match in matches:
        event = datetime.fromisoformat(match["event_time"])
        for report in reports:
            row = {"delivery_hash": match["delivery_hash"], "provider": report["provider"],
                   "event_time": match["event_time"], "state": "unavailable"}
            if report["status"] == "observed":
                received = datetime.fromisoformat(report["received_at"])
                row.update(received_at=report["received_at"], response_sha256=report["response_sha256"],
                           state="after_event" if received > event else "at_or_before_event")
            links.append(row)
    return links


def investigate(candidates, focus, *, verify=None, include=(), reason=None, address=None, providers=(), days=None,
                max_gap_seconds=None, cache_file=None, cache_ttl=None, runs=None):
    """No IP from a log is forwarded automatically. Match an explicit address to the replayed peer."""
    selected = {focus, *include}
    reason = (reason or "").strip()
    if include and (focus in include or not reason):
        raise ValueError("select other cases and give a --reason for their inclusion")
    if not include and reason:
        raise ValueError("--reason requires --include-case")
    if bool(address) != bool(providers) or (address and verify is None):
        raise ValueError("external lookup requires --lookup-ip, --provider and --verify-bucket together")
    if days is not None and ("abuseipdb" not in providers or not 1 <= days <= 365):
        raise ValueError("--abuse-days requires AbuseIPDB and must be between 1 and 365")
    if any(name not in intelligence.PROVIDERS for name in providers):
        raise ValueError("unsupported provider")
    ip = intelligence.public_ip(address) if address else None
    cases = [case for case in candidates if case["case_id"] in selected]
    if {c["case_id"] for c in cases} != selected:
        raise ValueError("case outside the resource index")
    result = correlate(cases, verify=verify, focus=focus, include_singletons=True,
                       max_gap_seconds=max_gap_seconds)
    # Anchor on the opening alert. A merged delivery alone cannot link its parent case.
    groups = [group for group in result["groups"]
              if any(r["opening"] and r["case_id"] == focus for r in group["timeline"])]
    group = groups[0] if len(groups) == 1 else None
    timeline = group["timeline"] if group else []
    if include and {r["case_id"] for r in timeline if r["opening"]} != selected:
        raise ValueError("selected opening alerts must share one eligible resource and run context")
    dossier = {
        "version": 1, "created_at": datetime.now(UTC).isoformat(), "focus": focus,
        "case_ids": sorted(selected), "inclusion_reason": reason or None, "mode": result["mode"],
        "cases": [{"case_id": case["case_id"], "status": case.get("status"),
                   "triage": (case.get("decision_trace") or {}).get("triage"),
                   "review_key": playbooks.review_key(case), "playbook_preview": playbooks.preview(case),
                   "source": case.get("source"), "rule_id": case.get("rule_id"),
                   "event_time": case.get("event_time"), "severity_native": case.get("severity_native"),
                   "sample": case.get("sample"), "dry_run": case.get("dry_run"),
                   "audit": [{"time": row.get("ts"), "action": row.get("action")} for row in case.get("audit") or []],
                   "proposal": (case.get("response_plan") or {}).get("type"),
                   "scope_reason": (case.get("decision_trace") or {}).get("reason"),
                   "policy_sha256": (case.get("origin") or {}).get("policy_sha256")} for case in cases],
        "group": group, "excluded": result["excluded"],
        "other_context_alerts": result["alerts_examined"] - len(timeline) - len(result["excluded"]),
        "assets": [asset(case) for case in cases], "incident_timeline": incident_timeline(cases),
        "activity_context": activity_context(next(case for case in cases if case["case_id"] == focus), runs),
        "identity_context": identity_context(cases, focus, group, verify, max_gap_seconds),
        "intelligence": None,
    }
    if "direct_comparison" in result:
        dossier["direct_comparison"] = result["direct_comparison"]
    if not ip and (cache_file is not None or cache_ttl is not None):
        raise ValueError("cache requires --lookup-ip and --provider")
    if not ip:
        return dossier
    peer = fingerprint("ip", ip)
    matches = [r for r in timeline if r.get("peer_hash") == peer]
    if not matches or group["run_hash"] or any(c.get("run_id") or c.get("sample") for c in cases):
        raise ValueError("no eligible peer in the replayed evidence, or sample/run marker present")
    reports = [intel_cache.lookup(name, ip, cache_file=cache_file, ttl=cache_ttl,
                                  days=days if days is not None else intelligence.ABUSE_DEFAULT_DAYS)
               for name in dict.fromkeys(providers)]
    dossier["intelligence"] = {"peer_hash": peer, "delivery_hashes": [r["delivery_hash"] for r in matches],
                               "reports": reports, "links": _intel_links(matches, reports)}
    return dossier


def review_reference(path, case, *, runs=None, identity_replay=None, related=None):
    """An operator-supplied reference, never an authorization or vendor attestation."""
    content = path.read_bytes()
    dossier = json.loads(content)
    if (not isinstance(dossier, dict) or dossier.get("version") != 1 or dossier.get("focus") != case["case_id"]
            or not isinstance(dossier.get("cases"), list)):
        raise ValueError("invalid investigation or wrong focus case")
    if "analyst" in dossier or "model_selection" in dossier:
        raise ValueError("analyst briefs are for investigation only, not approval evidence")
    rows = [r for r in dossier["cases"] if isinstance(r, dict) and r.get("case_id") == case["case_id"]]
    key = playbooks.review_key(case)
    if len(rows) != 1 or rows[0].get("review_key") != key or rows[0].get("playbook_preview") != playbooks.preview(case):
        raise ValueError("stale or mismatched investigation, review the current case")
    if rows[0].get("triage") != (case.get("decision_trace") or {}).get("triage"):
        raise ValueError("triage evidence changed, refresh the investigation")
    assets = [r for r in dossier.get("assets", []) if isinstance(r, dict) and r.get("case_id") == case["case_id"]]
    if len(assets) != 1 or assets[0].get("asset_snapshot") != (case.get("decision_trace") or {}).get("asset_snapshot"):
        raise ValueError("asset snapshot changed, refresh the investigation")
    if runs is not None and dossier.get("activity_context") != activity_context(case, runs):
        raise ValueError("activity context changed, refresh the investigation")
    if identity_replay is not None:
        ids = dossier.get("case_ids")
        if (not isinstance(ids, list) or not all(isinstance(cid, str) for cid in ids)
                or ids != sorted(set(ids)) or case["case_id"] not in ids):
            raise ValueError("invalid investigation case selection")
        include = set(ids) - {case["case_id"]}
        candidates = [case] + (related(include) if include else [])
        direct = dossier.get("direct_comparison") or {}
        if not isinstance(direct, dict):
            raise ValueError("invalid direct comparison")
        refreshed = investigate(candidates, case["case_id"], include=include, reason=dossier.get("inclusion_reason"),
                                max_gap_seconds=direct.get("max_gap_seconds_inclusive"), verify=identity_replay, runs=runs)
        if (refreshed["identity_context"] != dossier.get("identity_context")
                or refreshed["group"] != dossier.get("group")
                or refreshed.get("direct_comparison") != dossier.get("direct_comparison")):
            raise ValueError("identity evidence changed, refresh the investigation")
    return {"sha256": hashlib.sha256(content).hexdigest(), "review_key": key}
