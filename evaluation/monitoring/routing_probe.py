"""SSM payload. Return comparison results only, never configuration or credentials."""
import hashlib
import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path


def manager_route(expected_hash, expected_groups):
    text = Path("/var/ossec/etc/ossec.conf").read_text(encoding="utf8")
    root = ET.fromstring("<root>" + text + "</root>")  # noqa: S314 - local Wazuh configuration
    blocks = root.findall("./ossec_config/integration[name='custom-eventbridge']")
    ok = False
    if len(blocks) == 1:
        block = blocks[0]
        groups = {s.strip() for s in (block.findtext("group") or "").split(",")}
        ok = (len(block.findall("group")) == 1 and groups == set(expected_groups)
              and block.findtext("alert_format") == "json"
              and not any(block.findall(name) for name in ("level", "rule_id", "event_location")))
    raw = Path("/var/ossec/etc/rules/siemsoar_rules.xml").read_bytes()
    return {"filter_matches": ok, "rules_match": hashlib.sha256(raw).hexdigest() == expected_hash,
            "manager_active": subprocess.call(["systemctl", "is-active", "--quiet", "wazuh-manager"]) == 0}


def sensor_route(expected_hash):
    raw = Path("/var/lib/suricata/rules/siemsoar.rules").read_bytes()
    try:
        stats = json.loads(subprocess.check_output(["suricatasc", "-c", "ruleset-stats"], timeout=10))
    except (OSError, ValueError, subprocess.SubprocessError):
        stats = {"return": "unavailable"}
    return {"rules_match": hashlib.sha256(raw).hexdigest() == expected_hash,
            "engine_totals": [{k: row.get(k) for k in ("rules_loaded", "rules_failed", "rules_skipped")}
                              for row in stats["message"]] if stats["return"] == "OK" else []}
