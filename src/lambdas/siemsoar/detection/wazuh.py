"""Wazuh host alerts and Suricata EVE via Wazuh."""
from __future__ import annotations

import json
import re

from siemsoar.decision.policy import policy
from siemsoar.detection.fields import (
    INSTANCE_ID_RE,
    PLAN_EC2,
    PLAN_NONE,
    RUN_ID_RE,
    InvalidEvent,
    _dedup_key,
    _event_time,
    _hash,
    _plan,
    _trim_raw,
    dig,
    extract_entities,
    ocsf_caption,
)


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
