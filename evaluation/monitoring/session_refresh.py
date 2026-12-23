"""Foreground refresh for one timed lab session. No authority to start or extend it."""
import json
import time
from datetime import UTC, datetime, timedelta

from botocore.exceptions import BotoCoreError, ClientError
from siemsoar import aws

from evaluation.monitoring import auth, posture
from tools import labctl

POLL_SECONDS = 60
ROLES = ("suricata-sensor", "wazuh-manager")


class SessionEnded(Exception):
    pass


def session(*, running=False):
    try:
        timer = aws.client("scheduler").get_schedule(Name=labctl.schedule_name("siemsoar"))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            raise SessionEnded("no_timer") from exc
        raise
    target = timer["Target"]
    deadline = datetime.strptime(timer["ScheduleExpression"], "at(%Y-%m-%dT%H:%M:%S)").replace(tzinfo=UTC)
    if (timer["State"] != "ENABLED" or timer["ScheduleExpressionTimezone"] != "UTC"
            or target["Arn"] != labctl.STOP_TARGET or deadline <= datetime.now(UTC)):
        raise SessionEnded("inactive_timer")
    nodes = labctl.instances()
    ids = []
    for role in ROLES:
        matches = [i for i in nodes if i["role"] == role]
        allowed = ("running",) if running else ("pending", "running")
        if len(matches) != 1 or matches[0]["state"] not in allowed:
            raise SessionEnded("inactive_or_ambiguous_nodes")
        ids.append(matches[0]["id"])
    if not set(ids) <= set(json.loads(target["Input"])["InstanceIds"]):
        raise SessionEnded("nodes_outside_timer")
    return tuple(ids), deadline


def emit(state, **fields):
    print(json.dumps({"at": datetime.now(UTC).isoformat(), "state": state, **fields}), flush=True)


def _auth_health(interval, guard):
    try:
        minutes = min(1440, (interval + 59) // 60)
        emit("auth_health", report=auth.collect(minutes, guard=guard))
    except (BotoCoreError, ClientError, ValueError, RuntimeError, KeyError, TypeError, OSError) as exc:
        emit("auth_unavailable", error=type(exc).__name__)


def _intake(guard):
    try:
        from evaluation.monitoring.intake import collect

        report = collect(guard=guard)
        emit("intake_snapshot", report=report)
    except (BotoCoreError, ClientError, ValueError, RuntimeError, KeyError, TypeError, OSError, ImportError) as exc:
        emit("intake_unavailable", error=type(exc).__name__)


def watch():
    nodes = due = None
    while True:
        try:
            current, deadline = session()
            if nodes is None:
                nodes = current
                emit("watching", stop_at=deadline.isoformat())
            if current != nodes:
                raise SessionEnded("nodes_changed")

            def guard(host, manager, nodes=nodes):
                active, _ = session(running=True)
                if active != nodes or (host, manager) != nodes:
                    raise SessionEnded("nodes_changed")

            if due is None or datetime.now(UTC) >= due:
                try:
                    report = posture.collect(publish_snapshot=True, include_history=False, refresh_guard=guard)
                    if "capture_health" in report:
                        emit("suricata_capture", observation=report["capture_health"])
                    receipt = report["publication"]
                    due = datetime.fromisoformat(receipt["expires_at"])
                    emit(receipt["state"], due=due.isoformat(), sha256=receipt["sha256"])
                except (BotoCoreError, ClientError, ValueError, RuntimeError, KeyError, TypeError, OSError) as exc:
                    reason = str(exc) if isinstance(exc, posture.ObservationRejected) else type(exc).__name__
                    emit("refresh_failed", error=reason)
                    due = None
                else:
                    _auth_health(report["interval_seconds"], guard)
                    if report.get("xml_sha256_matches") and report.get("managed_sha256_matches"):
                        _intake(guard)
            now = datetime.now(UTC)
            wake = min(deadline, now + timedelta(seconds=POLL_SECONDS))
            if due and due > now:
                wake = min(wake, due)
            time.sleep(max(0, (wake - now).total_seconds()))
        except SessionEnded as exc:
            emit("stopped", reason=str(exc))
            return 0
