"""Build an analyst-selected local investigation. Never update operational cases."""
from datetime import UTC, datetime

from siemsoar.entities import fingerprint

from evaluation import intelligence
from evaluation.correlation import correlate


def investigate(candidates, focus, *, verify=None, include=(), reason=None, address=None, providers=(), days=None):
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
    result = correlate(cases, verify=verify, focus=focus, include_singletons=True)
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
                   "source": case.get("source"), "rule_id": case.get("rule_id"),
                   "event_time": case.get("event_time"), "severity_native": case.get("severity_native"),
                   "sample": case.get("sample"), "dry_run": case.get("dry_run"),
                   "audit": [{"time": row.get("ts"), "action": row.get("action")} for row in case.get("audit") or []],
                   "proposal": (case.get("response_plan") or {}).get("type"),
                   "scope_reason": (case.get("decision_trace") or {}).get("reason"),
                   "policy_sha256": (case.get("origin") or {}).get("policy_sha256")} for case in cases],
        "group": group, "excluded": result["excluded"],
        "other_context_alerts": result["alerts_examined"] - len(timeline) - len(result["excluded"]),
        "intelligence": None,
    }
    if not ip:
        return dossier
    peer = fingerprint("ip", ip)
    matches = [r for r in timeline if r.get("peer_hash") == peer]
    if not matches or group["run_hash"] or any(c.get("run_id") or c.get("sample") for c in cases):
        raise ValueError("no eligible peer in the replayed evidence, or sample/run marker present")
    reports = [intelligence.lookup(name, ip, days=days if days is not None else intelligence.ABUSE_DEFAULT_DAYS)
               for name in dict.fromkeys(providers)]
    dossier["intelligence"] = {"peer_hash": peer, "delivery_hashes": [r["delivery_hash"] for r in matches],
                               "reports": reports}
    return dossier
