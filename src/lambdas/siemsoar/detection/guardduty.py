"""AWS GuardDuty findings."""
from __future__ import annotations

import math
import re
from typing import Any

from siemsoar.decision.policy import finding_reference, finding_techniques, policy
from siemsoar.detection.fields import (
    INSTANCE_ID_RE,
    PLAN_EC2,
    PLAN_IAM,
    PLAN_NONE,
    InvalidEvent,
    _dedup_key,
    _event_time,
    _plan,
    _trim_raw,
    extract_entities,
    ocsf_caption,
)


def gd_mitre(finding_type: str) -> list[str]:
    """ATT&CK techniques for a GuardDuty finding type: a local override (longest prefix) first, otherwise the CTID
    mapping for exactly this type (names already normalised to AWS's current ones). No entry -> no technique."""
    mitre = policy()["guardduty"]["mitre"]
    override = max((m for m in mitre.get("overrides", []) if finding_type.startswith(m["prefix"])),
                   key=lambda m: len(m["prefix"]), default=None)
    if override:
        return list(override["techniques"])
    return list(finding_techniques().get(finding_type, []))


def _gd_resource(rtype: str, res: dict) -> tuple[str, str, dict]:
    """(resource kind, resource id, identifying facts) for the resource types SIEMSOAR understands."""
    if rtype == "Instance":
        details = res.get("instanceDetails", {})
        if not isinstance(details, dict):
            raise InvalidEvent("GuardDuty instanceDetails must be an object")
        iid = details.get("instanceId", "unknown")
        return "ec2_instance", iid, {"instance_id": iid}
    if rtype == "AccessKey":
        ak = res.get("accessKeyDetails", {})
        if not isinstance(ak, dict):
            raise InvalidEvent("GuardDuty accessKeyDetails must be an object")
        user, key = ak.get("userName", ""), ak.get("accessKeyId", "")
        # IAM unique-id prefixes: AKIA = long-term access key, ASIA = temporary STS credentials
        # (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids).
        # A temporary key changes with every session (each console login of the root user is a new ASIA key), so the
        # principal is the resource: one case per identity, not per session. It cannot be disabled by UpdateAccessKey.
        temporary = key.startswith("ASIA")
        rid = f"{user}/temporary-credentials" if temporary and user else (f"{user}/{key}" if user else key or "unknown")
        return "iam_access_key", rid, {"user_name": user, "access_key_id": key, "user_type": ak.get("userType"),
                                       "temporary": temporary}
    return rtype, "unknown", {}


def _gd_level(native: Any) -> tuple[dict | None, float | None]:
    """(AWS severity level containing `native`, its numeric value). A value in no published band: (None, value)."""
    try:
        value = float(native)
    except (TypeError, ValueError):
        return None, None
    if isinstance(native, bool) or not math.isfinite(value):
        return None, None
    return next((lv for lv in policy()["guardduty"]["levels"] if lv["minimum"] <= value <= lv["maximum"]), None), value


def _gd_severity(detail: dict) -> tuple[dict, dict | None]:
    """(severity fields, AWS level). A value outside AWS's published bands is kept, not dropped: severity_id 99 (Other)
    with the native value as its label, and no level (so no plan, no recommendation). A missing value is Unknown."""
    native = detail.get("severity")
    if native is None:
        return {"severity_id": 0, "severity": ocsf_caption(0), "severity_native": None}, None
    level, value = _gd_level(native)
    if level is None:
        return {"severity_id": 99, "severity": str(native), "severity_native": value if value is not None else str(native)}, None
    return {"severity_id": level["ocsf_severity_id"], "severity": level["caption"], "severity_native": value}, level


def _gd_plan(rtype: str, facts: dict) -> dict:
    """First policy entry for this resource type whose preconditions hold; otherwise no plan."""
    for entry in policy()["guardduty"]["plans"]:
        if entry["resource_type"] != rtype:
            continue
        if entry["plan"] == PLAN_EC2 and INSTANCE_ID_RE.match(facts["instance_id"]):
            return _plan(PLAN_EC2, {"instance_id": facts["instance_id"]})
        if entry["plan"] == PLAN_IAM:
            if (facts["user_name"] and facts["access_key_id"] and not facts.get("temporary")
                    and facts["user_type"] in entry.get("user_types", [facts["user_type"]])):
                return _plan(PLAN_IAM, {"user_name": facts["user_name"], "access_key_id": facts["access_key_id"]})
    return _plan()


def normalize_guardduty(detail: dict) -> dict:
    """GuardDuty severity is a number 1.0-10.0, split by AWS into four levels (policy `guardduty.levels`)."""
    ftype = detail.get("type", "Unknown")
    res = detail.get("resource", {})
    service = detail.get("service", {})
    if not isinstance(res, dict) or not isinstance(service, dict):
        raise InvalidEvent("GuardDuty resource and service fields must be objects")
    if not isinstance(ftype, str) or not ftype.strip():
        raise InvalidEvent("GuardDuty finding type must be a non-empty string")
    rtype = res.get("resourceType", "Unknown")
    if not isinstance(rtype, str) or not rtype:
        raise InvalidEvent("GuardDuty resourceType must be a non-empty string")
    finding_id, account, region = detail.get("id"), detail.get("accountId"), detail.get("region")
    if not isinstance(finding_id, str) or not finding_id:
        raise InvalidEvent("GuardDuty finding id is required")
    if not isinstance(account, str) or not re.fullmatch(r"\d{12}", account):
        raise InvalidEvent("GuardDuty accountId must contain 12 digits")
    if not isinstance(region, str) or not region:
        raise InvalidEvent("GuardDuty region is required")
    additional = service.get("additionalInfo", {})
    if not isinstance(additional, dict):
        raise InvalidEvent("GuardDuty service.additionalInfo must be an object")
    sample_value = additional.get("sample", False)
    sample = sample_value is True or (isinstance(sample_value, str) and sample_value.lower() == "true")

    severity, level = _gd_severity(detail)
    kind, resource_id, facts = _gd_resource(rtype, res)
    resource: dict[str, Any] = {"type": kind, "id": resource_id, "region": region, "account": account}
    gd = policy()["guardduty"]
    response = gd["response"]
    offer_response = level is not None and level["caption"] in response["eligible_levels"]
    entry = next((r for r in gd["plans"] if r["resource_type"] == rtype), None)
    catalogue = finding_reference()["resource_catalogue"]
    label = catalogue["labels"].get(ftype)
    marker_ok = type(sample_value) is bool or (isinstance(sample_value, str) and sample_value.lower() in {"true", "false"})
    plan = _plan()
    if sample:
        reason = "provider_sample"
    elif not marker_ok:
        reason = "invalid_sample_marker"
    elif ftype == "Unknown":
        reason = "missing_finding_type"
    elif level is None:
        reason = "unclassified_severity"
    elif not offer_response:
        reason = "level_excluded"
    elif not entry:
        reason = "unsupported_resource"
    elif not label or label != entry["catalogue_label"]:
        reason = "unverified_finding_resource"
    else:
        plan = _gd_plan(rtype, facts)
        reason = "eligible_for_scope_check" if plan["type"] != PLAN_NONE else (
            "temporary_credentials" if facts.get("temporary") else "resource_requirements_unmet")
    if reason in {"missing_finding_type", "unverified_finding_resource", "invalid_sample_marker",
                  "unclassified_severity", "resource_requirements_unmet"}:
        plan = _plan(rejected=reason)
    selection = {"resource_type": rtype, "severity_classified": level is not None,
                 "severity_path": "detail.severity", "sample_marker_present": "sample" in additional,
                 "sample_marker_valid": marker_ok, "sample": sample, "temporary": facts.get("temporary"),
                 "user_type": facts.get("user_type"), "selected": plan["type"], "reason": reason,
                 "offer_response": offer_response if level else None,
                 "operator_policy": {"path": "guardduty.response", **response},
                 "resource_policy": entry,
                 "catalogue": {"source": catalogue["source"], "sha256": catalogue["sha256"], "label": label,
                               "generated_at": catalogue["generated_at"]},
                 "vendor_band": {k: level[k] for k in ("caption", "minimum", "maximum", "source")} if level else None}
    # the activity that produced THIS delivery: for a recurring finding (service.count > 1) it is eventLastSeen, not the
    # first occurrence hours earlier (lab 2026-10-19: root usage first seen 04:06, cases at 07:30-09:30 measured 4.4 h)
    event_time = _event_time(service.get("eventLastSeen") or service.get("eventFirstSeen") or detail.get("createdAt"),
                             "GuardDuty event time")
    entities = extract_entities("guardduty", detail)
    # GuardDuty keeps the finding id when the activity recurs and only bumps service.count / updatedAt, so the id alone
    # would make every recurrence look like an EventBridge re-delivery and drop it. One delivery = one finding version.
    version = detail.get("updatedAt") or service.get("count") or ""
    return {
        "source": "guardduty",
        "source_id": finding_id,
        "delivery_id": ("sample:" if sample else "") + f"{finding_id}@{version}",
        "rule_id": ftype,
        "title": detail.get("title", ftype),
        "description": detail.get("description", ""),
        **severity,
        "recommendation": level["recommendation"] if level else None,
        "approve_statement": response["medium_approval"] if level and level["caption"] == "Medium" and not sample else None,
        "event_time": event_time,
        "resource": resource,
        "mitre": gd_mitre(ftype),
        "response_plan": plan,
        "plan_basis": f"{reason} | {level['caption']}" if level else reason,
        "selection": selection,
        "severity_source": (level or policy()["guardduty"])["source"],
        "dedup_key": _dedup_key("guardduty", "gd-sample" if sample else "gd",
                                {"rule_id": ftype, "resource_id": resource_id, "resource_type": kind, "source": "guardduty"}),
        "sample": sample,
        "run_id": None,
        "extra": entities or None,
        "raw": _trim_raw(detail),
    }
