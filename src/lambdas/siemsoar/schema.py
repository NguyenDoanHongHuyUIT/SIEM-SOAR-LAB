"""Normalise GuardDuty / Wazuh (incl. Suricata) alerts into one common alert schema.

What is decided here is parsing and validation. Everything that is a *judgement* (severity bands, which finding may
trigger which response, ATT&CK mapping, which raw fields become context, the de-duplication key) is read from
policy.toml, so changing an input source or a policy does not need a code change. Every alert carries `severity_id`
(OCSF), `severity` (the OCSF caption, or for Suricata the ET label) and `severity_native` (the vendor's own value).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import UTC, datetime
from typing import Any

from .policy import entity_paths, finding_reference, finding_techniques, policy
from .util import iso

INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")
RUN_ID_RE = re.compile(r"(?<![A-Za-z0-9_-])run_id=([A-Za-z0-9_-]{4,64})(?![A-Za-z0-9_-])")
INTEGRAL_RE = re.compile(r"-?[0-9]+(?:[.]0+)?")
MAX_RAW_BYTES = 200_000

PLAN_EC2 = "ec2_isolate"
PLAN_IAM = "iam_key_disable"
PLAN_NONE = "none"


class UnsupportedEvent(ValueError):
    """Raised when an EventBridge event is not a supported alert source."""


class InvalidEvent(ValueError):
    """Raised when a supported source sends fields that cannot support reliable processing or measurement."""


# --------------------------------------------------------------------------- generic field access
def dig(obj: Any, path: str) -> Any:
    """Value at a dotted path ("a.b.0.c": digits index lists); None when any step is missing or not traversable."""
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
        if cur is None:
            return None
    return cur


def _scalar(value: Any) -> str | int | float | bool | None:
    """Only scalars are context; containers and empty strings are not (they would bloat DynamoDB and the cards)."""
    if isinstance(value, bool) or (isinstance(value, (int, float)) and math.isfinite(value)):
        return value
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def extract_entities(family: str, detail: dict) -> dict[str, Any]:
    """Context named by policy `entities.<family>`: first path that holds a scalar wins; integers are coerced."""
    integers = set(policy()["entities"]["integers"]["names"])
    out: dict[str, Any] = {}
    for name, paths in entity_paths(family).items():
        for path in paths:
            value = _scalar(dig(detail, path))
            if value is None:
                continue
            if name in integers and isinstance(value, str):
                # Wazuh stores JSON numbers as doubles and prints some as "80.000000": accept integral decimals only
                if not INTEGRAL_RE.fullmatch(value):
                    continue  # a non-numeric "port" is noise, try the next path
                value = int(value.split(".", 1)[0])
            out[name] = value
            break
    return out


# --------------------------------------------------------------------------- time, severity, hashing
def _event_time(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidEvent(f"missing {field}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as err:
        raise InvalidEvent(f"invalid {field}: expected ISO-8601 timestamp") from err
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidEvent(f"invalid {field}: timezone offset is required")
    return iso(parsed.astimezone(UTC))


def ocsf_caption(severity_id: int) -> str:
    """Caption of an OCSF severity_id (policy `ocsf.severity_id`)."""
    return dict(policy()["ocsf"]["severity_id"]).get(severity_id, "Unknown")


def severity_summary(case: dict) -> str:
    """What the approver reads: vendor-native severity and OCSF caption. Cases created before the OCSF fields hold a
    number on the retired 0-100 scale (with `severity_label`): shown as such, never converted."""
    if "severity_id" not in case:
        return f"{case.get('severity_label', 'unknown')} (legacy score {case.get('severity', '?')}/100)"
    native = case.get("severity_native")
    label = native if native is not None else case.get("severity", "Unknown")
    return f"{label} (OCSF: {ocsf_caption(case['severity_id'])})"


def wazuh_normalize(level: int) -> int:
    """Wazuh's own function, verbatim: wazuh-indexer-plugins commit f04d6fcd9019dbfa9b7655f1813dc0e06fca0fb0,
    integrations/amazon-security-lake/src/wazuh_ocsf_converter.py L10-27."""
    if level >= 15:     # (5) Critical
        severity = 5
    elif level >= 11:   # (4) High
        severity = 4
    elif level >= 8:    # (3) Medium
        severity = 3
    elif level >= 4:    # (2) Low
        severity = 2
    elif level >= 0:    # (1) Informational
        severity = 1
    else:
        severity = 0    # (0) Unknown

    return severity


def _hash(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode(), usedforsecurity=False).hexdigest()[:20]


def _dedup_key(source: str, family_prefix: str, values: dict[str, Any]) -> str:
    fields = policy()["dedup"][source]
    return _hash(family_prefix, *(str(values.get(f, "")) for f in fields))


def _trim_raw(obj: dict) -> dict:
    """Keep the stored raw alert below the EventBridge/DynamoDB-friendly size bound."""
    blob = json.dumps(obj, default=str)
    if len(blob) <= MAX_RAW_BYTES:
        return obj
    slim = dict(obj)
    slim.pop("full_log", None)
    return {**{k: slim[k] for k in list(slim)[:12]}, "_truncated": True}


def gd_mitre(finding_type: str) -> list[str]:
    """ATT&CK techniques for a GuardDuty finding type: a local override (longest prefix) first, otherwise the CTID
    mapping for exactly this type (names already normalised to AWS's current ones). No entry -> no technique."""
    mitre = policy()["guardduty"]["mitre"]
    override = max((m for m in mitre.get("overrides", []) if finding_type.startswith(m["prefix"])),
                   key=lambda m: len(m["prefix"]), default=None)
    if override:
        return list(override["techniques"])
    return list(finding_techniques().get(finding_type, []))


def _plan(plan_type: str = PLAN_NONE, params: dict | None = None, **notes: Any) -> dict:
    return {"type": plan_type, "params": params or {}, **notes}


# --------------------------------------------------------------------------- GuardDuty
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


# --------------------------------------------------------------------------- Wazuh / Suricata
def _wazuh_plan(groups: list[str], agent_name: str, agent_ip: str | None) -> dict:
    """The rule asks for a response through its `resp_<plan>` group; the agent decides whether it can be honoured."""
    pol = policy()
    prefix = pol["wazuh"]["response"]["group_prefix"]
    requests = {g[len(prefix):] for g in groups if g.startswith(prefix)}
    stages = set(groups) & {"siemsoar_active", "siemsoar_enforce", "siemsoar_shadow", "siemsoar_deprecated"}
    versions = {g for g in groups if g.startswith("siemsoar_rev_")}
    if len(requests) > 1 or len(stages) > 1 or len(versions) > 1:
        return _plan(rejected="conflicting_rule_groups")
    if stages & {"siemsoar_shadow", "siemsoar_deprecated"}:
        return _plan(rejected="inactive_rule")
    requested = next(iter(requests), PLAN_NONE)
    if requested not in {PLAN_EC2, PLAN_NONE}:
        return _plan(rejected="unsupported_request")
    if requested != PLAN_EC2:
        return _plan()
    if not stages:
        return _plan(rejected="missing_lifecycle")
    order = pol["resolution"]["wazuh_agent"]
    if "instance_id" in order and INSTANCE_ID_RE.match(agent_name):
        return _plan(PLAN_EC2, {"instance_id": agent_name})
    resolvers = [r for r in order if r != "instance_id"]
    if resolvers:  # enrichment looks the instance up; with no unique match the plan stays `none`
        return _plan(requested=PLAN_EC2, resolve_via=resolvers,
                     unresolved={"agent_name": agent_name, "agent_ip": agent_ip})
    return _plan(requested=PLAN_EC2)


def _suricata_severity(detail: dict) -> dict:
    """ET's signature_severity as delivered (Wazuh keeps the EVE metadata lists). There is no published mapping from ET
    to OCSF, so none is made: severity_id 99 (Other), the ET value as the label. No value: severity_id 0, "Unknown"."""
    delivered = dig(detail, policy()["suricata"]["signature_severity_path"])
    value = ", ".join(str(v) for v in delivered) if isinstance(delivered, list) else delivered
    if not isinstance(value, str) or not value.strip():
        return {"severity_id": 0, "severity": ocsf_caption(0), "severity_native": None}
    return {"severity_id": 99, "severity": value.strip(), "severity_native": value.strip()}


def _wazuh_severity(level: int) -> dict:
    severity_id = wazuh_normalize(level)
    return {"severity_id": severity_id, "severity": ocsf_caption(severity_id), "severity_native": level}


def normalize_wazuh(detail: dict) -> dict:
    """Wazuh level is 0-16; Suricata EVE alerts arrive through Wazuh."""
    rule = detail.get("rule", {})
    agent = detail.get("agent", {})
    if not isinstance(rule, dict) or not isinstance(agent, dict):
        raise InvalidEvent("Wazuh rule and agent fields must be objects")
    data = detail.get("data", {})
    raw_groups = rule.get("groups", [])
    if not isinstance(data, dict) or not isinstance(raw_groups, list) or any(not isinstance(g, str) for g in raw_groups):
        raise InvalidEvent("Wazuh data must be an object and rule.groups a list of strings")
    groups = raw_groups
    pol = policy()["wazuh"]
    is_suricata = pol["suricata_group"] in groups or (data.get("event_type") == "alert"
                                                      and isinstance(data.get("alert"), dict))
    source = "suricata" if is_suricata else "wazuh"

    rule_id = str(rule.get("id", "unknown"))
    agent_name = agent.get("name")
    if (type(rule.get("id")) not in (str, int) or not rule_id.strip() or rule_id == "unknown"
            or not isinstance(agent_name, str) or not agent_name.strip()):
        raise InvalidEvent("Wazuh rule.id and agent.name are required")
    entities = extract_entities("wazuh", detail)
    native = rule.get("level")
    if native is not None and (type(native) not in (str, int) or not re.fullmatch(r"[0-9]{1,2}", str(native))
                               or int(native) > pol["level_max"]):
        raise InvalidEvent(f"Wazuh rule.level must be an integer from 0 to {pol['level_max']}")
    if is_suricata:
        severity = _suricata_severity(detail)
    elif native is None:
        severity = {"severity_id": 0, "severity": ocsf_caption(0), "severity_native": None}
    else:
        severity = _wazuh_severity(int(native))
    full_log = detail.get("full_log", "") or ""
    if not isinstance(full_log, str):
        raise InvalidEvent("Wazuh full_log must be a string")
    markers = set(RUN_ID_RE.findall(full_log)) | set(RUN_ID_RE.findall(json.dumps(data, default=str)))
    run_id = next(iter(markers)) if len(markers) == 1 else None
    signature = entities.get("signature_id") and dig(detail, "data.alert.signature")
    raw_mitre = rule.get("mitre", {}) or {}
    if not isinstance(raw_mitre, dict) or not isinstance(raw_mitre.get("id", []), list):
        raise InvalidEvent("Wazuh rule.mitre.id must be a list")
    mitre = [t for t in raw_mitre.get("id", []) if isinstance(t, str)]
    event_time = _event_time(detail.get("timestamp"), "Wazuh timestamp")

    resource_type = "ec2_instance" if INSTANCE_ID_RE.match(agent_name) else "agent"
    values = {"rule_id": rule_id, "resource_id": agent_name, "src_ip": entities.get("src_ip", ""),
              "dest_ip": entities.get("dest_ip", ""), "resource_type": resource_type, "source": source}
    return {
        "source": source,
        "source_id": detail.get("id") or _hash(json.dumps(detail, default=str, sort_keys=True)),
        "rule_id": rule_id,
        "title": signature if isinstance(signature, str) and signature else rule.get("description", f"Wazuh rule {rule_id}"),
        "description": rule.get("description", ""),
        **severity,
        "event_time": event_time,
        "resource": {"type": resource_type, "id": agent_name, "region": None, "account": None},
        "mitre": mitre,
        "response_plan": (_wazuh_plan(groups, agent_name, entities.get("agent_ip")) if native is not None
                          else _plan(rejected="missing_rule_level")),
        "dedup_key": _dedup_key(source, "wz", values),
        "sample": False,
        "run_id": run_id,
        "run_id_conflict": len(markers) > 1,
        "raw": _trim_raw(detail),
        "extra": {**entities, "groups": groups, "location": detail.get("location")},
    }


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
