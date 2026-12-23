"""Ingest pipeline: dedup, create case, start the Step Functions workflow."""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable

from siemsoar import aws, dispatch
from siemsoar.analysis.explanation import origin_of
from siemsoar.config import settings
from siemsoar.decision import playbooks
from siemsoar.states import Status, is_terminal
from siemsoar.storage.evidence import store_raw
from siemsoar.storage.store import CaseStore
from siemsoar.util import new_case_id

log = logging.getLogger("ingest")


def ingest(alert: dict, store: CaseStore | None = None,
           start: Callable[[str], str] | None = None) -> dict:
    """Persist each delivery once, then dispatch the workflow for a newly opened case."""
    store = store or CaseStore()
    delivery = f"{alert['source']}:{alert.get('delivery_id') or alert['source_id']}"
    duplicate = {"action": "duplicate_delivery", "source_id": alert["source_id"]}
    if store.delivery_seen(delivery):
        return duplicate
    cfg, case_id = settings(), new_case_id()
    resource = alert["resource"]
    evidence = store_raw(alert)
    case = {
        "case_id": case_id, "status": Status.NEW.value, "source": alert["source"],
        "source_id": alert["source_id"], "rule_id": alert["rule_id"], "title": alert["title"],
        "description": alert["description"], "severity": alert["severity"], "severity_id": alert["severity_id"],
        "severity_native": alert.get("severity_native"), "recommendation": alert.get("recommendation"),
        "approve_statement": alert.get("approve_statement"), "event_time": alert["event_time"],
        "resource": resource, "resource_id": resource["id"], "mitre": alert["mitre"],
        "response_plan": alert["response_plan"], "dedup_key": alert["dedup_key"],
        "sample": alert.get("sample", False), "run_id": alert.get("run_id"),
        "extra": alert.get("extra"), "raw_ref": evidence["key"] if evidence else None,
        "origin": origin_of(alert, evidence),
    }
    if playbooks.assist_only():
        case["analysis_candidate"] = case["response_plan"]
        case["response_plan"] = {"type": "none", "params": {}}
        case["approve_statement"] = None
    request = None
    for attempt in range(5):
        if attempt:
            # Spread contenders across the next retry, bounded well below the ingest timeout.
            time.sleep(random.uniform(0, 0.02 * 2 ** (attempt - 1)))
            if store.delivery_seen(delivery):
                return duplicate
        lock = store.active_lock(alert["dedup_key"])
        current = None
        if lock:
            current = store.merge_target(lock["case_id"])
            if (not current or is_terminal(current["status"])
                    or bool(current.get("sample")) != bool(alert.get("sample"))):
                store.release_dedup(alert["dedup_key"], lock["case_id"])
                continue
        elif request is None:
            request = dispatch.intent(case_id, cfg)
        if store.record_delivery(delivery, case, cfg.dedup_window, request, lock, current):
            if current:
                return {"case_id": current["case_id"], "action": "deduplicated"}
            break
    else:
        raise RuntimeError("delivery contention: retry with fresh case state")
    # Never remove a committed receipt on an ambiguous StartExecution response.
    # The stream consumer reconciles or retries the same Standard execution.
    execution_arn = start(case_id) if start else dispatch.submit(aws.client("stepfunctions"), case_id, request)
    store.confirm_dispatch(case_id, execution_arn)
    log.info("case created", extra={"ctx": {"case_id": case_id, "source": alert["source"]}})
    return {"case_id": case_id, "action": "created", "execution_arn": execution_arn}
