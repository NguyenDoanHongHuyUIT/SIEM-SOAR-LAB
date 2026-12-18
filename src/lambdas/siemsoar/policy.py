"""Load and validate policy.toml (stdlib `tomllib`, so the Lambda package needs no extra dependency).

The policy is data, not code: a mistake in it must fail loudly at import/cold start, never turn into a silently wrong
severity or a response plan on the wrong resource. `validate` is also what the unit tests call on edited copies.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from functools import cache
from pathlib import Path
from typing import Any

from .playbooks import catalog

POLICY_PATH = Path(__file__).with_name("policy.toml")
PLANS = frozenset(catalog()["playbooks"])
RESOLVERS = {"instance_id", "private_ip", "name_tag"}
DEDUP_FIELDS = {"rule_id", "resource_id", "src_ip", "dest_ip", "resource_type", "source"}
BASES = {"vendor", "standard", "operator-policy"}
SECTION_KEYS = {"basis", "source", "reason"}  # provenance fields of a section, never data of it


class PolicyError(ValueError):
    """policy.toml is malformed or inconsistent."""


def _need(cond: bool, message: str) -> None:
    if not cond:
        raise PolicyError(message)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate(doc: dict) -> dict:
    """Return `doc` if it is usable, otherwise raise PolicyError naming the first problem."""
    _need(doc.get("version") == 1, "policy version must be 1")

    ocsf = doc.get("ocsf", {})
    severity_ids = ocsf.get("severity_id", [])
    _need(bool(severity_ids) and all(len(e) == 2 and isinstance(e[0], int) and isinstance(e[1], str) for e in severity_ids),
          "ocsf.severity_id must be [[id, caption], ...]")
    known_ids = {e[0] for e in severity_ids}
    _need({0, 99} <= known_ids, "ocsf.severity_id must define 0 (Unknown) and 99 (Other)")
    _need(bool(ocsf.get("asset_criticality")) and all(isinstance(c, str) for c in ocsf["asset_criticality"]),
          "ocsf.asset_criticality must list captions")

    gd = doc.get("guardduty", {})
    levels = gd.get("levels", [])
    _need(bool(levels), "guardduty.levels is required")
    for level in levels:
        caption = level.get("caption")
        _need(isinstance(caption, str) and bool(caption) and _number(level.get("minimum")) and _number(level.get("maximum"))
              and level["minimum"] <= level["maximum"], f"guardduty.levels {caption!r}: needs caption, minimum <= maximum")
        _need(level.get("ocsf_severity_id") in known_ids, f"guardduty.levels {caption}: unknown ocsf_severity_id")
        _need(isinstance(level.get("recommendation"), str) and bool(level["recommendation"]),
              f"guardduty.levels {caption}: recommendation is required")
    bands = sorted(levels, key=lambda lv: lv["minimum"])
    _need(all(a["maximum"] < b["minimum"] for a, b in zip(bands[:-1], bands[1:], strict=True)), "overlapping GuardDuty levels")
    captions = {lv["caption"] for lv in levels}
    _need(len(captions) == len(levels), "duplicate GuardDuty level")
    response = gd.get("response", {})
    eligible = response.get("eligible_levels")
    _need(response.get("basis") == "operator-policy" and isinstance(eligible, list)
          and all(isinstance(c, str) and c in captions for c in eligible)
          and len(set(eligible)) == len(eligible), "guardduty.response needs explicit operator-policy eligible_levels")
    _need(bool(response.get("medium_approval")), "guardduty.response.medium_approval is required")
    scope = doc.get("scope", {})
    _need(scope.get("basis") == "operator-policy" and isinstance(scope.get("workload_zone"), str)
          and bool(scope["workload_zone"].strip()), "scope needs operator-policy workload_zone")
    resources = set()
    for plan in gd.get("plans", []):
        _need(plan.get("basis") == "operator-policy", "guardduty.plans must be operator-policy")
        _need(plan.get("resource_type") not in resources, "duplicate GuardDuty resource plan")
        resources.add(plan.get("resource_type"))
        _need(isinstance(plan.get("catalogue_label"), str) and bool(plan["catalogue_label"]),
              "guardduty.plans need a catalogue_label")
        _need(plan.get("plan") in PLANS, f"guardduty.plans: unknown plan {plan.get('plan')!r}")
        _need(isinstance(plan.get("resource_type"), str) and plan.get("resource_kind"),
              "guardduty.plans entries need resource_type and resource_kind")
    mitre = gd.get("mitre", {})
    _need(isinstance(mitre, dict) and bool(mitre.get("mapping_file")), "guardduty.mitre.mapping_file is required")
    seen = set()
    for m in mitre.get("overrides", []):
        _need(isinstance(m.get("prefix"), str) and m["prefix"] and m["prefix"] not in seen,
              f"guardduty.mitre.overrides: bad or duplicate prefix {m.get('prefix')!r}")
        seen.add(m["prefix"])
        _need(bool(m.get("techniques")) and all(isinstance(t, str) for t in m["techniques"]),
              f"guardduty.mitre.overrides {m['prefix']}: techniques must be a non-empty list")
        _need(m.get("basis") in BASES and bool(m.get("reason")),
              f"guardduty.mitre.overrides {m['prefix']}: state its basis and reason")

    wz = doc.get("wazuh", {})
    _need(_number(wz.get("level_max")) and wz["level_max"] > 0, "wazuh.level_max must be positive")
    _need(bool(wz.get("response", {}).get("group_prefix")) and bool(wz.get("suricata_group")), "wazuh group names missing")
    reviewable = wz["response"].get("reviewable")
    _need(isinstance(reviewable, list) and all(isinstance(x, str) and len(x.split(":")) == 3
          and x.split(":")[0] in {"wazuh", "suricata"} and x.split(":")[1].isdigit()
          and x.split(":")[2] == "ec2_isolate" for x in reviewable)
          and len(set(reviewable)) == len(reviewable), "invalid wazuh.response.reviewable bindings")
    _need(bool(doc.get("suricata", {}).get("signature_severity_path")), "suricata.signature_severity_path is required")
    order = doc.get("resolution", {}).get("wazuh_agent", [])
    _need(bool(order) and set(order) <= RESOLVERS, f"resolution.wazuh_agent must be a subset of {sorted(RESOLVERS)}")

    for source in ("guardduty", "wazuh", "suricata"):
        fields = doc.get("dedup", {}).get(source)
        _need(bool(fields) and set(fields) <= DEDUP_FIELDS, f"dedup.{source} must be a subset of {sorted(DEDUP_FIELDS)}")
    for family in ("wazuh", "guardduty"):
        for name, paths in _without_provenance(doc.get("entities", {}).get(family, {})).items():
            _need(bool(paths) and all(isinstance(p, str) and p for p in paths), f"entities.{family}.{name}: paths needed")
    _check_provenance(doc)
    return doc


def _without_provenance(section: dict) -> dict:
    return {k: v for k, v in section.items() if k not in SECTION_KEYS}


def _sections(name: str, table: dict):
    """Every table of the document: `name` itself, its sub-tables and array entries."""
    yield name, table
    for key, value in table.items():
        if isinstance(value, dict):
            yield from _sections(f"{name}.{key}", value)
        elif isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            for i, entry in enumerate(value):
                yield from _sections(f"{name}.{key}[{i}]", entry)


def _check_provenance(doc: dict) -> None:
    """Every section states where it comes from: a published source, or plainly that it is the operator's policy."""
    for top, table in doc.items():
        if not isinstance(table, dict):
            continue
        for name, section in _sections(top, table):
            basis = section.get("basis")
            _need(basis in BASES, f"{name}: basis must be one of {sorted(BASES)}")
            if basis == "operator-policy":
                _need(isinstance(section.get("reason"), str) and bool(section["reason"]), f"{name}: reason is required")
            else:
                source = section.get("source")
                _need(isinstance(source, str) and source.startswith("https://"), f"{name}: source must be an https URL")


@cache
def policy() -> dict:
    return validate(tomllib.loads(POLICY_PATH.read_text(encoding="utf-8")))


def entity_paths(family: str) -> dict[str, list[str]]:
    """{entity name: raw alert paths} of `entities.<family>`, without the section's provenance fields."""
    return _without_provenance(policy()["entities"][family])


@cache
def finding_reference() -> dict:
    """Read both the ATT&CK lookup and the exact AWS resource labels from the bundled snapshot."""
    path = POLICY_PATH.with_name(policy()["guardduty"]["mitre"]["mapping_file"])
    doc = json.loads(path.read_text(encoding="utf-8"))
    _need(doc.get("kind") == "guardduty-attack-mapping" and bool(doc.get("finding_types")),
          f"{path.name} is not a guardduty-attack-mapping snapshot")
    catalogue = doc["resource_catalogue"]
    digest = hashlib.sha256(json.dumps(catalogue["labels"], sort_keys=True).encode()).hexdigest()
    _need(digest == catalogue["sha256"], "resource catalogue digest mismatch")
    return doc


@cache
def finding_techniques() -> dict[str, list[str]]:
    return finding_reference()["finding_types"]


def reload_for_tests(text: str | None = None) -> dict:
    """Drop the cache; with `text`, validate that document instead (returns it, does not replace the cache)."""
    policy.cache_clear()
    finding_reference.cache_clear()
    finding_techniques.cache_clear()
    return validate(tomllib.loads(text)) if text is not None else policy()
