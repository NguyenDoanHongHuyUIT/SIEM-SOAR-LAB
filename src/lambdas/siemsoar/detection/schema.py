"""Route new events and replay stored details through the same source adapters."""
from siemsoar.detection.fields import (
    PLAN_EC2,
    PLAN_IAM,
    PLAN_NONE,
    RUN_ID_RE,
    InvalidEvent,
    UnsupportedEvent,
    dig,
    ocsf_caption,
    severity_summary,
)
from siemsoar.detection.guardduty import gd_mitre, normalize_guardduty
from siemsoar.detection.wazuh import normalize_wazuh, wazuh_normalize

__all__ = [
    "PLAN_EC2", "PLAN_IAM", "PLAN_NONE", "RUN_ID_RE", "InvalidEvent", "UnsupportedEvent",
    "dig", "gd_mitre", "normalize_detail", "normalize_event", "normalize_guardduty", "normalize_wazuh",
    "ocsf_caption", "severity_summary", "wazuh_normalize",
]


def normalize_detail(source: str, detail: dict) -> dict:
    """Recheck recorded source identity. An unrecognized source has no fallback parser."""
    if not isinstance(detail, dict):
        raise InvalidEvent("recorded detail must be an object")
    if source == "guardduty":
        return normalize_guardduty(detail)
    if source not in ("wazuh", "suricata"):
        raise UnsupportedEvent(f"unknown recorded source {source!r}")
    alert = normalize_wazuh(detail)
    if alert["source"] != source:
        raise InvalidEvent("recorded source disagrees with Wazuh detail")
    return alert


def normalize_event(event: dict) -> dict:
    """Dispatch on the EventBridge envelope."""
    if not isinstance(event, dict):
        raise InvalidEvent("EventBridge event must be an object")
    source, detail = event.get("source"), event.get("detail")
    if source == "aws.guardduty" and event.get("detail-type") == "GuardDuty Finding":
        if not isinstance(detail, dict):
            raise InvalidEvent("GuardDuty detail must be an object")
        alert = normalize_guardduty(detail)
    elif source == "siemsoar.wazuh":
        if not isinstance(detail, dict):
            raise InvalidEvent("Wazuh detail must be an object")
        alert = normalize_wazuh(detail)
    else:
        raise UnsupportedEvent(f"unsupported source {source!r}")
    alert["envelope_scope"] = {k: event[k] for k in ("account", "region") if isinstance(event.get(k), str)}
    return alert
