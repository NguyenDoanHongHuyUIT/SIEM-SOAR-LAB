"""Ingest pipeline: dedup, create case, start the Step Functions workflow."""

from __future__ import annotations

import hashlib
import json
import logging
import random
import time
from collections.abc import Callable

from botocore.exceptions import ClientError

from . import aws
from .config import settings
from .explanation import origin_of
from .states import Status, is_terminal
from .store import CaseNotFound, CaseStore
from .util import new_case_id

log = logging.getLogger("ingest")


def store_raw(alert: dict) -> dict | None:
    """Persist the raw alert as evidence (best effort: never block case creation)."""
    bucket = settings().evidence_bucket
    if not bucket:
        return None
    body = json.dumps(alert["raw"], default=str).encode()
    digest = hashlib.sha256(body).hexdigest()
    key = f"raw/{alert['event_time'][:10]}/{alert['source']}-{digest}.json"
    try:
        result = aws.client("s3").put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json")
        return {"key": key, "sha256": digest, "version_id": result.get("VersionId"),
                "truncated": bool(alert["raw"].get("_truncated"))}
    except ClientError:
        log.warning("raw alert store failed", exc_info=True)
        return None


def _start(case_id: str) -> str:
    cfg = settings()
    res = aws.client("stepfunctions").start_execution(
        stateMachineArn=cfg.state_machine_arn, name=case_id,
        input=json.dumps({"case_id": case_id, "config": cfg.workflow_config()}))
    return res["executionArn"]


def ingest(alert: dict, store: CaseStore | None = None,
           start: Callable[[str], str] | None = None) -> dict:
    """Persist each delivery once, then dispatch the workflow for a newly opened case."""
    store = store or CaseStore()
    start = start or _start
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
    for attempt in range(5):
        if attempt:
            # Spread contenders across the next retry, bounded well below the ingest timeout.
            time.sleep(random.uniform(0, 0.02 * 2 ** (attempt - 1)))
            if store.delivery_seen(delivery):
                return duplicate
        lock = store.active_lock(alert["dedup_key"])
        current = None
        if lock:
            try:
                current = store.get_case(lock["case_id"])
            except CaseNotFound:
                pass  # stale legacy lock
            if (not current or is_terminal(current["status"])
                    or bool(current.get("sample")) != bool(alert.get("sample"))):
                store.release_dedup(alert["dedup_key"], lock["case_id"])
                continue
        if store.record_delivery(delivery, case, cfg.dedup_window, lock, current):
            if current:
                return {"case_id": current["case_id"], "action": "deduplicated"}
            break
    else:
        raise RuntimeError("delivery contention: retry with fresh case state")
    try:
        execution_arn = start(case_id)
    except Exception as err:
        store.release_dedup(alert["dedup_key"], case_id)
        store.transition(case_id, Status.FAILED, detail={"reason": "start_execution_failed", "error": str(err)})
        store.forget_delivery(delivery)
        raise
    store.update_case(case_id, execution_arn=execution_arn)
    log.info("case created", extra={"ctx": {"case_id": case_id, "source": alert["source"]}})
    return {"case_id": case_id, "action": "created", "execution_arn": execution_arn}
