"""Stable subject references for read-only investigation. Never select a response target here."""
import hashlib
import json
import re
from ipaddress import ip_address

from siemsoar.detection.schema import dig

VERSION = 1


def fingerprint(*values):
    return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def _ip(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        ip = ip_address(value)
    except ValueError:
        return None
    if not (ip.is_multicast or ip.is_loopback or ip.is_unspecified or ip.is_link_local):
        return str(ip)
    return None


def _peer(raw, paths):
    values = {path: dig(raw, path) for path in paths if dig(raw, path) is not None}
    addresses = {_ip(v) for v in values.values()}
    if len(addresses) == 1 and None not in addresses:
        return {"peer_hash": fingerprint("ip", addresses.pop()), "peer_paths": sorted(values)}
    return {}


def resolve(alert, envelope):
    """Lab agent names are provisioned from IMDS instance-id. Never use an IP as an identity."""
    source, raw = alert["source"], alert["raw"]
    result = {"version": VERSION, "sample": alert.get("sample"), "run_hash": (
        fingerprint("run", alert["run_id"]) if alert.get("run_id") else None)}

    def skip(reason):
        return {**result, "state": reason}

    if alert.get("sample"):
        return skip("sample")
    if raw.get("_truncated"):
        return skip("truncated")
    if alert.get("run_id_conflict"):
        return skip("run_conflict")
    if alert.get("response_plan", {}).get("rejected") == "conflicting_rule_groups":
        return skip("rule_conflict")
    account, region = envelope.get("account"), envelope.get("region")
    peer = {}
    if source == "guardduty":
        if ((account is not None and account != raw["accountId"]) or (region is not None and region != raw["region"])):
            return skip("scope_conflict")
        account, region = raw["accountId"], raw["region"]
        selection = alert["selection"]
        if not selection["sample_marker_valid"]:
            return skip("invalid_sample_marker")
        label = selection["catalogue"].get("label")
        if not label or label != (selection.get("resource_policy") or {}).get("catalogue_label"):
            return skip("unverified_resource_type")
        if selection["resource_type"] == "AccessKey":
            path = "resource.accessKeyDetails.accessKeyId"
            key = dig(raw, path)
            if not isinstance(key, str) or not re.fullmatch("AKIA[A-Z0-9]{16}", key):
                return skip("unverified_access_key")
            return {**result, "state": "resolved", "kind": "iam_access_key", "id_path": path,
                    "scope_paths": ["accountId"], "entity_hash": fingerprint("iam_access_key", account, key)}
        path = "resource.instanceDetails.instanceId"
        scope_paths = ["accountId", "region"]
        peer = _peer(raw, ["service.action.networkConnectionAction.remoteIpDetails.ipAddressV4"])
    elif source in {"wazuh", "suricata"}:
        if not dig(raw, "agent.id") or dig(raw, "agent.id") == "000" or dig(raw, "data.aws") is not None:
            return skip("collector_only")
        path = "agent.name"
        scope_paths = ["event.account", "event.region"]
        if source == "suricata":
            local = _ip(dig(raw, "agent.ip"))
            src, dst = (_ip(dig(raw, key)) for key in ("data.src_ip", "data.dest_ip"))
            if not local or not src or not dst or src == dst or local not in {src, dst}:
                return skip("observer_only")
            peer = _peer(raw, ["data.dest_ip" if local == src else "data.src_ip"])
            peer["endpoint_paths"] = ["agent.ip", "data.src_ip" if local == src else "data.dest_ip"]
        else:
            peer = _peer(raw, ["data.srcip", "data.src_ip"])
    else:
        return skip("unsupported_source")
    iid = dig(raw, path)
    if not isinstance(iid, str) or not re.fullmatch("i-(?:[a-f0-9]{8}|[a-f0-9]{17})", iid):
        return skip("unverified_instance")
    if (not isinstance(account, str) or not re.fullmatch("[0-9]{12}", account)
            or not isinstance(region, str) or not re.fullmatch("[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+", region)):
        return skip("missing_scope")
    return {**result, **peer, "state": "resolved", "kind": "ec2_instance", "id_path": path,
            "scope_paths": scope_paths, "entity_hash": fingerprint("ec2_instance", account, region, iid)}
